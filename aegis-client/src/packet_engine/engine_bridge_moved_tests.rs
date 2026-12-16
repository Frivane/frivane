//! The engine tells the device when a pass moved TCP bytes between a flow
//! and its relay bridge, and only then.
//!
//! Windows x86_64 2026-12-12: an upload through the tunnel moved bytes into
//! the bridge while no packet crossed the device, the next wait ran to the
//! 15.6 ms timer tick, and the upload stopped at 0.4 MB/s against 10.9 MB/s
//! down. The Windows device counts the call as work; every other device keeps
//! the default, which does nothing, so their passes and waits do not change.
use super::*;
use crate::relay_runtime_types::{ConnectTarget, UdpPacket};
use aegis_client::packet_engine::services::{EngineEvent, EventSink, RelayWork};
use smoltcp::wire::{
    Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
};
use std::{
    sync::{atomic::AtomicUsize, Mutex},
    thread,
};
use tokio::{io::AsyncReadExt, net::TcpStream, sync::mpsc};

const APP: Ipv4Address = Ipv4Address::new(10, 7, 0, 2);
const SITE: Ipv4Address = Ipv4Address::new(203, 0, 113, 7);

/// A relay that reads everything the bridge carries and counts it.
struct Reader(Arc<AtomicUsize>);
impl EventSink for Reader {
    fn emit(&self, _: &'static str, _: EngineEvent, _: &'static str, _: serde_json::Value) {}
}
impl RelayServices for Reader {
    fn tcp<'a>(
        &'a self,
        mut stream: TcpStream,
        _: &'a RelaySettings,
        _: String,
        _: u16,
    ) -> RelayWork<'a, ()> {
        let read = self.0.clone();
        Box::pin(async move {
            let mut buffer = [0u8; 4096];
            while let Ok(n) = stream.read(&mut buffer).await {
                if n == 0 {
                    break;
                }
                read.fetch_add(n, Ordering::SeqCst);
            }
            Ok(())
        })
    }
    fn udp_once<'a>(
        &'a self,
        _: &'a RelaySettings,
        _: ConnectTarget,
        _: &'a [u8],
    ) -> RelayWork<'a, Vec<u8>> {
        Box::pin(std::future::pending())
    }
    fn udp_flow<'a>(
        &'a self,
        _: &'a RelaySettings,
        _: &'a str,
        _: u16,
        out: mpsc::Receiver<Vec<u8>>,
        incoming: mpsc::Sender<UdpPacket>,
    ) -> RelayWork<'a, ()> {
        Box::pin(async move {
            let _held = (out, incoming);
            std::future::pending().await
        })
    }
}

#[derive(Clone, Default)]
struct Device {
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    moved: Arc<AtomicUsize>,
}
impl PacketIo for Device {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.queue.lock().unwrap().pop_front())
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.sent.lock().unwrap().push(packet.to_vec());
        Ok(())
    }
    fn bridge_moved(&mut self) {
        self.moved.fetch_add(1, Ordering::SeqCst);
    }
}

fn segment(control: TcpControl, seq: u32, ack: Option<u32>, payload: &[u8]) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: 35001,
        dst_port: 443,
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|ack| TcpSeqNumber(ack as i32)),
        window_len: 65535,
        window_scale: None,
        max_seg_size: (control == TcpControl::Syn).then_some(1220),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    };
    let ip = Ipv4Repr {
        src_addr: APP,
        dst_addr: SITE,
        next_header: smoltcp::wire::IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let mut packet = vec![0; ip.buffer_len() + tcp.buffer_len()];
    let checksum = smoltcp::phy::ChecksumCapabilities::default();
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksum);
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut packet[ip.buffer_len()..]),
        &APP.into(),
        &SITE.into(),
        &checksum,
    );
    packet
}

/// The engine's SYN-ACK to the app: its initial sequence number.
fn syn_ack(sent: &[Vec<u8>]) -> Option<u32> {
    sent.iter().find_map(|packet| {
        let ip = Ipv4Packet::new_checked(packet.as_slice()).ok()?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        (tcp.syn() && tcp.ack()).then(|| tcp.seq_number().0 as u32)
    })
}

fn until(what: &str, deadline: Duration, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + deadline;
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn only_a_pass_that_moved_bridge_bytes_tells_the_device() {
    let device = Device::default();
    let read = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let engine = {
        let (mut device, stop, read) = (device.clone(), stop.clone(), read.clone());
        thread::spawn(move || {
            run_ready_with_services(
                &mut device,
                RelaySettings::default(),
                Arc::new(Reader(read)),
                stop,
                16,
                Duration::from_secs(30),
                1280,
                "127.0.0.1:9".parse().unwrap(),
                || {},
            )
        })
    };
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        device.moved.load(Ordering::SeqCst),
        0,
        "a quiet engine moved no bridge bytes"
    );

    device
        .queue
        .lock()
        .unwrap()
        .push_back(segment(TcpControl::Syn, 1000, None, &[]));
    let mut isn = None;
    until("the SYN-ACK", Duration::from_secs(5), || {
        isn = syn_ack(&device.sent.lock().unwrap());
        isn.is_some()
    });
    let ack = Some(isn.unwrap().wrapping_add(1));
    assert_eq!(
        device.moved.load(Ordering::SeqCst),
        0,
        "the handshake moved no bridge bytes"
    );

    let upload = vec![0x5a; 1000];
    {
        let mut queue = device.queue.lock().unwrap();
        queue.push_back(segment(TcpControl::None, 1001, ack, &[]));
        queue.push_back(segment(TcpControl::Psh, 1001, ack, &upload));
    }
    until("the upload at the relay", Duration::from_secs(5), || {
        read.load(Ordering::SeqCst) == upload.len()
    });
    stop.store(true, Ordering::Release);
    engine.join().unwrap().unwrap();
    assert!(
        device.moved.load(Ordering::SeqCst) >= 1,
        "the pass that wrote the upload into the bridge told the device"
    );
}
