//! Actual packet-engine DNS dispatch using the production binary relay adapter.
use aegis_client::packet_engine::engine::{run_ready_with_services, PacketIo, TunnelStats};
use std::{
    collections::VecDeque,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Clone, Default)]
struct Wire {
    input: Arc<Mutex<VecDeque<Vec<u8>>>>,
    output: Arc<Mutex<VecDeque<Vec<u8>>>>,
}
impl PacketIo for Wire {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.input.lock().unwrap().pop_front())
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.output.lock().unwrap().push_back(packet.to_vec());
        Ok(())
    }
}
struct Engine {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<io::Result<TunnelStats>>>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap().unwrap();
    }
}

pub(super) async fn assert_dns_refusal(
    settings: &aegis_core::RelaySettings,
    resolver: std::net::SocketAddr,
) {
    let wire = Wire::default();
    let stop = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut device = wire.clone();
    let done = stop.clone();
    let settings = settings.clone();
    let engine = Engine {
        stop,
        thread: Some(std::thread::spawn(move || {
            run_ready_with_services(
                &mut device,
                settings,
                Arc::new(crate::ingress::wide::packet_engine_services::ClientRelayServices),
                done,
                16,
                Duration::from_secs(30),
                1280,
                resolver,
                move || {
                    let _ = ready_tx.send(());
                },
            )
        })),
    };
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .unwrap()
        .unwrap();
    // AAAA, not locally synthesized A: this must enter real secure UDP relay.
    let dns =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07refusal\x04test\x00\x00\x1c\x00\x01";
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((28 + dns.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[198, 19, 255, 1]);
    packet[16..20].copy_from_slice(&aegis_core::tunnel_policy::ANCHOR_V4.octets());
    packet[20..22].copy_from_slice(&41001u16.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
    // IPv4 permits a zero UDP checksum; only the IP header needs a checksum.
    let mut sum: u32 = packet[..20]
        .chunks_exact(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet.extend_from_slice(dns);
    wire.input.lock().unwrap().push_back(packet);
    let response = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(packet) = wire.output.lock().unwrap().pop_front() {
                if packet.len() >= 40 && packet[9] == 17 && packet[28..30] == [0x12, 0x34] {
                    break packet;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("actual packet-engine DNS did not fail closed");
    assert_eq!(response[31] & 0x0f, 2, "DNS refusal must return SERVFAIL");
    assert_eq!(&response[34..36], &[0, 0], "no DNS answers after refusal");
    drop(engine); // stop AND join, never detach the packet-engine worker
}
