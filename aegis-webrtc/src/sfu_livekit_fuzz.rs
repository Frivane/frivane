use super::{decode_negotiation_signal, refused_signal_coordinate, MAX_SIGNAL_MESSAGE};
use std::os::unix::io::AsRawFd;

extern "C" {
    fn dup(fd: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn close(fd: i32) -> i32;
}

struct SilenceStderr {
    saved: i32,
}

impl SilenceStderr {
    fn new() -> Self {
        // SAFETY: dup/dup2 only retarget this process's stderr for the
        // campaign. Restored on drop. The parser logs a refusal coordinate
        // for every malformed signal; a ten-minute run would fill the disk.
        let saved = unsafe { dup(2) };
        if saved >= 0 {
            if let Ok(devnull) = std::fs::File::open("/dev/null") {
                unsafe {
                    dup2(devnull.as_raw_fd(), 2);
                }
            }
        }
        Self { saved }
    }
}

impl Drop for SilenceStderr {
    fn drop(&mut self) {
        if self.saved >= 0 {
            unsafe {
                dup2(self.saved, 2);
                close(self.saved);
            }
        }
    }
}

fn exercise(message: &[u8]) {
    let started = std::time::Instant::now();
    let _ = refused_signal_coordinate(message);
    let decoded = decode_negotiation_signal(message);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    if message.len() > MAX_SIGNAL_MESSAGE {
        assert!(decoded.is_err());
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config {
        cases: 64,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Off)),
        ..proptest::test_runner::Config::default()
    })]
    #[test]
    fn livekit_signal_bytes_stay_bounded(
        message in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048)
    ) {
        let _silence = SilenceStderr::new();
        exercise(&message);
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
fn untrusted_livekit_signal_campaign() {
    let seconds: u64 = std::env::var("AEGIS_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(600);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let mut rng = Xor(0x11FE_0000_0000_0001);
    let mut message = Vec::new();
    let mut cases = 0u64;
    let mut slow = 0u64;
    let mut max_us = 0u128;
    let _silence = SilenceStderr::new();
    while std::time::Instant::now() < deadline {
        let len = match rng.next() % 8 {
            0 => 0,
            1 => 1,
            2 => 8,
            3 => MAX_SIGNAL_MESSAGE,
            4 => MAX_SIGNAL_MESSAGE + 1,
            _ => (rng.next() as usize) % 4097,
        };
        message.clear();
        message.resize(len, 0);
        for byte in &mut message {
            *byte = (rng.next() & 0xff) as u8;
        }
        let started = std::time::Instant::now();
        exercise(&message);
        let us = started.elapsed().as_micros();
        max_us = max_us.max(us);
        if us > 5_000_000 {
            slow += 1;
            break;
        }
        cases += 1;
    }
    drop(_silence);
    let line = format!(
        "target=livekit-signal seconds={seconds} cases={cases} max_us={max_us} slow={slow}\n"
    );
    print!("{line}");
    // Optional campaign record; nothing is written unless asked for.
    if let Some(dir) = std::env::var_os("AEGIS_FUZZ_EVIDENCE_DIR") {
        let dir = std::path::Path::new(&dir);
        if std::fs::create_dir_all(dir).is_ok() {
            let _ = std::fs::write(dir.join("fuzz-livekit-signal.txt"), &line);
        }
    }
    assert_eq!(slow, 0, "livekit signal parser had a call slower than 5s");
}
