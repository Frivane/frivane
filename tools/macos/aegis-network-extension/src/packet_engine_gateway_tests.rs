//! B-06 macOS LAN gateway (G2): the packet device under the gateway gate.
//! A closed gate ends every LAN flow the engine holds (RST towards the
//! engine) and drops the engine's output to a client; with gateway mode
//! off the device behaves exactly as before.
use super::*;
use crate::bridge::PacketBridge;
use crate::gateway_gate::GatewayGate;
use crate::gateway_scope::{GatewayScope, LanGeneration};
use aegis_client::capture_lease_gate::CaptureLeaseDeadline;
use std::sync::atomic::AtomicU64;

const MS: u64 = 1_000_000;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const CLIENT: [u8; 4] = [192, 168, 64, 7];
const LOCAL: [u8; 4] = [198, 19, 255, 1];
const REMOTE: [u8; 4] = [203, 0, 113, 7];

fn tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 0x50;
    p[33] = flags;
    p
}

fn fields(p: &[u8]) -> ([u8; 4], [u8; 4], u16, u16, u32, u32, u8) {
    (
        p[12..16].try_into().unwrap(),
        p[16..20].try_into().unwrap(),
        u16::from_be_bytes([p[20], p[21]]),
        u16::from_be_bytes([p[22], p[23]]),
        u32::from_be_bytes(p[24..28].try_into().unwrap()),
        u32::from_be_bytes(p[28..32].try_into().unwrap()),
        p[33],
    )
}

struct Rig {
    now: Arc<AtomicU64>,
    bridge: LeasedPacketBridge,
    device: NePacketDevice,
    gate: &'static GatewayGate,
}

fn rig(configured: bool) -> Rig {
    let now = Arc::new(AtomicU64::new(10_000 * MS));
    let clock = now.clone();
    let deadline = CaptureLeaseDeadline::default();
    deadline.replace(Some(u64::MAX)).unwrap();
    let bridge = LeasedPacketBridge::with_clock(PacketBridge::default(), deadline, move || {
        Ok(clock.load(Ordering::SeqCst))
    });
    let gate: &'static GatewayGate = Box::leak(Box::new(GatewayGate::new()));
    if configured {
        let scope = GatewayScope::parse(br#"{"schema":1,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[{"interface":"bridge100","client_cidrs":["192.168.64.0/24"]}]}"#).unwrap();
        let lan = LanGeneration::parse_key("bridge100:23:192.168.64.1/24").unwrap();
        gate.admit_heartbeat(&scope, &lan, now.load(Ordering::SeqCst));
    }
    let device =
        NePacketDevice::new(bridge.clone(), Arc::new(AtomicBool::new(false))).with_gate(gate);
    Rig {
        now,
        bridge,
        device,
        gate,
    }
}

/// The app opens a flow and the engine answers it.
fn open(rig: &mut Rig, src: [u8; 4], sport: u16) {
    rig.bridge
        .from_os(&tcp(src, REMOTE, sport, 443, 1000, 0, SYN))
        .unwrap();
    assert!(rig.device.receive().unwrap().is_some());
    assert_eq!(rig.device.receive().unwrap(), None);
    rig.device
        .send(&tcp(REMOTE, src, 443, sport, 5000, 1001, SYN | ACK))
        .unwrap();
}

fn drain_output(rig: &Rig) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| rig.bridge.to_os().unwrap()).collect()
}

#[test]
fn gateway_lapse_resets_lan_flows_toward_the_engine_only() {
    let mut rig = rig(true);
    open(&mut rig, CLIENT, 40001);
    open(&mut rig, LOCAL, 40002);
    assert_eq!(drain_output(&rig).len(), 2);
    // The heartbeat lease lapses.
    rig.now.fetch_add(501 * MS, Ordering::SeqCst);
    let reset = rig
        .device
        .receive()
        .unwrap()
        .expect("a reset for the LAN flow");
    assert_eq!(
        fields(&reset),
        (CLIENT, REMOTE, 40001, 443, 1001, 5001, RST | ACK)
    );
    // Only the LAN flow: the Mac's own flow is untouched.
    assert_eq!(rig.device.receive().unwrap(), None);
    assert_eq!(rig.device.receive().unwrap(), None);
    assert!(rig.device.flows.has_app_port(40002));
    assert_eq!(
        rig.gate.counters()[crate::gateway_gate::Counter::FlowsAborted as usize],
        1
    );
}

#[test]
fn gateway_close_resets_an_unanswered_lan_flow_without_ack() {
    let mut rig = rig(true);
    rig.bridge
        .from_os(&tcp(CLIENT, REMOTE, 40003, 443, 7000, 0, SYN))
        .unwrap();
    assert!(rig.device.receive().unwrap().is_some());
    assert_eq!(rig.device.receive().unwrap(), None);
    rig.gate.close();
    let reset = rig.device.receive().unwrap().expect("a reset");
    assert_eq!(fields(&reset), (CLIENT, REMOTE, 40003, 443, 7001, 0, RST));
}

#[test]
fn gateway_output_to_a_client_is_delivered_only_while_open() {
    let mut rig = rig(true);
    let to_client = tcp(REMOTE, CLIENT, 443, 40001, 1, 1, ACK);
    let to_local = tcp(REMOTE, LOCAL, 443, 40002, 1, 1, ACK);
    let to_other = tcp(REMOTE, [10, 0, 0, 7], 443, 40003, 1, 1, ACK);
    rig.device.send(&to_client).unwrap();
    rig.device.send(&to_local).unwrap();
    rig.device.send(&to_other).unwrap();
    assert_eq!(drain_output(&rig), [to_client.clone(), to_local.clone()]);
    rig.now.fetch_add(501 * MS, Ordering::SeqCst);
    rig.device.send(&to_client).unwrap();
    rig.device.send(&to_local).unwrap();
    assert_eq!(drain_output(&rig), [to_local]);
    assert!(!rig.bridge.is_sealed());
}

#[test]
fn gateway_off_device_is_unchanged() {
    let mut rig = rig(false);
    open(&mut rig, CLIENT, 40001);
    let to_other = tcp(REMOTE, [10, 0, 0, 7], 443, 40003, 1, 1, ACK);
    rig.device.send(&to_other).unwrap();
    assert_eq!(drain_output(&rig).len(), 2);
    rig.now.fetch_add(10_000 * MS, Ordering::SeqCst);
    assert_eq!(rig.device.receive().unwrap(), None);
    assert!(rig.device.flows.len() == 1);
}
