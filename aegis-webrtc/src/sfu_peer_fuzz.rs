use super::{Vp8FrameAssembler, MAX_ENCODED, MAX_PENDING_PACKETS, MAX_RTP_PAYLOAD};
use bytes::Bytes;
use rtc::rtp::Packet as RtpPacket;

fn rtp(sequence: u16, timestamp: u32, marker: bool, payload: &[u8]) -> RtpPacket {
    let mut packet = RtpPacket::default();
    packet.header.sequence_number = sequence;
    packet.header.timestamp = timestamp;
    packet.header.marker = marker;
    packet.payload = Bytes::copy_from_slice(payload);
    packet
}

fn exercise(
    frames: &mut Vp8FrameAssembler,
    sequence: u16,
    timestamp: u32,
    marker: bool,
    payload: &[u8],
) {
    let started = std::time::Instant::now();
    let released = frames.push(rtp(sequence, timestamp, marker, payload));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(frames.pending.len() <= MAX_PENDING_PACKETS);
    if let Some(frame) = released {
        assert!(!frame.is_empty());
        assert!(frame.len() <= MAX_ENCODED);
    }
    if payload.len() > MAX_RTP_PAYLOAD {
        assert!(
            frames
                .pending
                .values()
                .all(|packet| packet.payload.len() <= MAX_RTP_PAYLOAD),
            "oversized payload stored"
        );
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config {
        cases: 64,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Off)),
        ..proptest::test_runner::Config::default()
    })]
    #[test]
    fn vp8_assembler_bytes_stay_bounded(
        payload in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1500),
        sequence in proptest::prelude::any::<u16>(),
        timestamp in proptest::prelude::any::<u32>(),
        marker in proptest::prelude::any::<bool>(),
    ) {
        let mut frames = Vp8FrameAssembler::default();
        exercise(&mut frames, sequence, timestamp, marker, &payload);
    }
}

struct Xor(u64);
impl Xor {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
#[ignore = "ten-minute untrusted-input campaign"]
fn untrusted_vp8_assembler_campaign() {
    let seconds: u64 = std::env::var("AEGIS_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(600);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let mut rng = Xor(0x0A8_0000_0000_0001);
    let mut frames = Vp8FrameAssembler::default();
    let mut payload = Vec::new();
    let mut cases = 0u64;
    let mut slow = 0u64;
    let mut max_us = 0u128;
    while std::time::Instant::now() < deadline {
        let count = (rng.next() % 8) + 1;
        let started = std::time::Instant::now();
        for _ in 0..count {
            let len = match rng.next() % 8 {
                0 => 0,
                1 => 1,
                2 => MAX_RTP_PAYLOAD,
                3 => MAX_RTP_PAYLOAD + 1,
                _ => (rng.next() as usize) % (MAX_RTP_PAYLOAD + 1),
            };
            payload.clear();
            payload.resize(len, 0);
            for byte in &mut payload {
                *byte = (rng.next() & 0xff) as u8;
            }
            exercise(
                &mut frames,
                rng.next() as u16,
                rng.next() as u32,
                rng.next().is_multiple_of(2),
                &payload,
            );
        }
        let us = started.elapsed().as_micros();
        max_us = max_us.max(us);
        if us > 5_000_000 {
            slow += 1;
            break;
        }
        cases += 1;
    }
    let line = format!(
        "target=vp8-assembler seconds={seconds} cases={cases} max_us={max_us} slow={slow}\n"
    );
    print!("{line}");
    // Optional campaign record; nothing is written unless asked for.
    if let Some(dir) = std::env::var_os("AEGIS_FUZZ_EVIDENCE_DIR") {
        let dir = std::path::Path::new(&dir);
        if std::fs::create_dir_all(dir).is_ok() {
            let _ = std::fs::write(dir.join("fuzz-vp8-assembler.txt"), &line);
        }
    }
    assert_eq!(slow, 0, "vp8 assembler had a call slower than 5s");
}
