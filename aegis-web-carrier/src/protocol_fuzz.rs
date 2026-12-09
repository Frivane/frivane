use super::{Frame, Reply, CANCEL, FIN, HEADER, OPEN, RESPONSE_HEADER, ROTATE};
use bytes::Bytes;
use proptest::prelude::*;

fn runner() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 64,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Off)),
        ..proptest::test_runner::Config::default()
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
fn reply_and_frame_reject_a_limit_that_overflows_the_length_check() {
    // `header + usize::MAX` panics in debug before the comparison. The
    // parser has to refuse that limit instead.
    assert!(Reply::decode(Bytes::from(vec![0u8; RESPONSE_HEADER]), usize::MAX).is_err());
    assert!(Frame::decode(Bytes::from(vec![0u8; HEADER]), usize::MAX).is_err());

    let reply = Reply {
        id: [2; 32],
        sequence: 7,
        fin: true,
        data: Bytes::from_static(b"ok"),
    }
    .encode();
    let decoded = Reply::decode(reply, 32).unwrap();
    assert!(decoded.fin);
    assert_eq!(&decoded.data[..], b"ok");

    let frame = Frame {
        id: [2; 32],
        sequence: 3,
        ack: 1,
        flags: OPEN,
        data: Bytes::from_static(b"go"),
    }
    .encode();
    let decoded = Frame::decode(frame, 32).unwrap();
    assert_eq!(decoded.flags, OPEN);
    assert_eq!(&decoded.data[..], b"go");
    assert!(Frame::decode(
        Frame {
            id: [2; 32],
            sequence: 3,
            ack: 1,
            flags: OPEN | FIN | CANCEL,
            data: Bytes::from_static(b"go"),
        }
        .encode(),
        32,
    )
    .is_ok());
}

fn exercise_reply(body: &[u8], max: usize) {
    let started = std::time::Instant::now();
    let result = Reply::decode(Bytes::copy_from_slice(body), max);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    if let Ok(reply) = result {
        assert!(reply.data.len() <= max);
        assert!(reply.fin == (body.get(RESPONSE_HEADER - 1) == Some(&1)));
    }
}

fn exercise_frame(body: &[u8], max: usize) {
    let started = std::time::Instant::now();
    let result = Frame::decode(Bytes::copy_from_slice(body), max);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    if let Ok(frame) = result {
        assert!(frame.data.len() <= max);
        assert_ne!(frame.id, [0; 32]);
        assert_eq!(frame.flags & !(OPEN | FIN | CANCEL | ROTATE), 0);
    }
}

fn exercise_descriptor(body: &[u8]) {
    let started = std::time::Instant::now();
    if body.len() > 4096 {
        return;
    }
    let parsed = serde_json::from_slice::<crate::Descriptor>(body);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    if let Ok(descriptor) = parsed {
        assert!(descriptor.authority.len() <= body.len());
        assert!(descriptor.path.len() <= body.len());
    }
}

proptest! {
    #![proptest_config(runner())]
    #[test]
    fn web_response_bytes_stay_bounded(body in proptest::collection::vec(any::<u8>(), 0..2048), max in 0usize..32 * 1024) {
        exercise_reply(&body, max);
        exercise_frame(&body, max);
        exercise_descriptor(&body);
    }
}

fn record(name: &str, seconds: u64, cases: u64, max_us: u128, slow: u64) {
    let line =
        format!("target={name} seconds={seconds} cases={cases} max_us={max_us} slow={slow}\n");
    print!("{line}");
    // Optional campaign record; nothing is written unless asked for.
    if let Some(dir) = std::env::var_os("AEGIS_FUZZ_EVIDENCE_DIR") {
        let dir = std::path::Path::new(&dir);
        if std::fs::create_dir_all(dir).is_ok() {
            let _ = std::fs::write(dir.join(format!("fuzz-{name}.txt")), &line);
        }
    }
    assert_eq!(slow, 0, "{name} had a call slower than 5s");
}

#[test]
#[ignore = "ten-minute untrusted-input campaign"]
fn untrusted_web_response_campaign() {
    let seconds: u64 = std::env::var("AEGIS_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(600);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let mut rng = Xor(0xA11C_E5A1_15C0_FFEE);
    let mut body = Vec::new();
    let mut cases = 0u64;
    let mut slow = 0u64;
    let mut max_us = 0u128;
    let cap = RESPONSE_HEADER + 32 * 1024;
    while std::time::Instant::now() < deadline {
        let len = match rng.next() % 8 {
            0 => 0,
            1 => RESPONSE_HEADER,
            2 => cap,
            3 => cap + 1,
            _ => (rng.next() as usize) % (cap + 1),
        };
        body.clear();
        body.resize(len, 0);
        for byte in &mut body {
            *byte = (rng.next() & 0xff) as u8;
        }
        let max = if rng.next().is_multiple_of(16) {
            usize::MAX
        } else {
            (rng.next() as usize) % (32 * 1024 + 1)
        };
        let started = std::time::Instant::now();
        exercise_reply(&body, max);
        exercise_frame(&body, max);
        exercise_descriptor(&body);
        let us = started.elapsed().as_micros();
        max_us = max_us.max(us);
        if us > 5_000_000 {
            slow += 1;
            break;
        }
        cases += 1;
    }
    record("web-response", seconds, cases, max_us, slow);
}
