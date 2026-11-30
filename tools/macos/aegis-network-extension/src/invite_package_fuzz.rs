use super::{InvitePackage, CODES, MAX_PACKAGE_BYTES};
use aegis_client::public_profile_file::MAX_PUBLIC_BYTES;
use proptest::prelude::*;

fn runner() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 64,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Off)),
        ..proptest::test_runner::Config::default()
    }
}

fn exercise(bytes: &[u8]) {
    let started = std::time::Instant::now();
    let parsed = InvitePackage::parse(bytes);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    match parsed {
        Ok(package) => {
            assert!(package.device_id().len() <= 64);
            for member in package.public() {
                assert!(!member.is_empty());
                assert!(member.len() as u64 <= MAX_PUBLIC_BYTES);
            }
            assert_eq!(package.profile_sha256().len(), 64);
        }
        Err(code) => assert!(CODES.contains(&code), "{code}"),
    }
    if bytes.len() > MAX_PACKAGE_BYTES {
        assert_eq!(InvitePackage::parse(bytes).unwrap_err(), "invite_oversized");
    }
}

proptest! {
    #![proptest_config(runner())]
    #[test]
    fn invite_bytes_stay_bounded(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        exercise(&bytes);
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
fn untrusted_invite_campaign() {
    let seconds: u64 = std::env::var("AEGIS_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(600);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let mut rng = Xor(0x10A1_7E00_0000_0001);
    let mut bytes = Vec::new();
    let mut cases = 0u64;
    let mut slow = 0u64;
    let mut max_us = 0u128;
    while std::time::Instant::now() < deadline {
        let len = match rng.next() % 8 {
            0 => 0,
            1 => 1,
            2 => 256,
            3 => MAX_PACKAGE_BYTES,
            4 => MAX_PACKAGE_BYTES + 1,
            _ => (rng.next() as usize) % 8193,
        };
        bytes.clear();
        bytes.resize(len, 0);
        for byte in &mut bytes {
            *byte = (rng.next() & 0xff) as u8;
        }
        let started = std::time::Instant::now();
        exercise(&bytes);
        let us = started.elapsed().as_micros();
        max_us = max_us.max(us);
        if us > 5_000_000 {
            slow += 1;
            break;
        }
        cases += 1;
    }
    let line = format!(
        "target=aegis-invite seconds={seconds} cases={cases} max_us={max_us} slow={slow}\n"
    );
    print!("{line}");
    // Optional campaign record; nothing is written unless asked for.
    if let Some(dir) = std::env::var_os("AEGIS_FUZZ_EVIDENCE_DIR") {
        let dir = std::path::Path::new(&dir);
        if std::fs::create_dir_all(dir).is_ok() {
            let _ = std::fs::write(dir.join("fuzz-aegis-invite.txt"), &line);
        }
    }
    assert_eq!(slow, 0, "invite parser had a call slower than 5s");
}
