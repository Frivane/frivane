use super::ChromeProfile;
use proptest::prelude::*;

fn runner() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 64,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Off)),
        ..proptest::test_runner::Config::default()
    }
}

fn exercise(text: &str) {
    let started = std::time::Instant::now();
    let result = ChromeProfile::parse(text);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    if result.is_ok() {
        assert!(text.len() <= super::MAX_PROFILE_TEXT);
        assert!(super::profile_nesting(text) <= super::MAX_PROFILE_NESTING);
    }
}

proptest! {
    #![proptest_config(runner())]
    #[test]
    fn chrome_profile_text_does_not_panic_or_grow(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096)
    ) {
        let text = String::from_utf8_lossy(&bytes);
        exercise(&text);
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
fn untrusted_chrome_profile_campaign() {
    let seconds: u64 = std::env::var("AEGIS_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(600);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let mut rng = Xor(0xC4A0_51E0_F11E_0001);
    let seed = include_str!("../../../aegis-chrome-profile/chrome-stable.toml")
        .as_bytes()
        .to_vec();
    let mut raw = Vec::new();
    let mut cases = 0u64;
    let mut slow = 0u64;
    let mut max_us = 0u128;
    let cap = super::MAX_PROFILE_TEXT;
    while std::time::Instant::now() < deadline {
        let len = match rng.next() % 8 {
            0 => 0,
            1 => seed.len(),
            2 => cap,
            3 => cap + 1,
            _ => (rng.next() as usize) % (4096 + 1),
        };
        raw.clear();
        if rng.next().is_multiple_of(3) {
            raw.extend_from_slice(&seed);
            if !raw.is_empty() {
                let index = (rng.next() as usize) % raw.len();
                raw[index] = (rng.next() & 0xff) as u8;
            }
        }
        raw.resize(len.max(raw.len()), 0);
        raw.truncate(len);
        for byte in raw.iter_mut().skip(if rng.next().is_multiple_of(3) {
            seed.len().min(len)
        } else {
            0
        }) {
            *byte = (rng.next() & 0xff) as u8;
        }
        let started = std::time::Instant::now();
        let text = String::from_utf8_lossy(&raw);
        exercise(&text);
        let us = started.elapsed().as_micros();
        max_us = max_us.max(us);
        if us > 5_000_000 {
            slow += 1;
            break;
        }
        cases += 1;
    }
    let line = format!(
        "target=chrome-profile seconds={seconds} cases={cases} max_us={max_us} slow={slow}\n"
    );
    print!("{line}");
    // Optional campaign record; nothing is written unless asked for.
    if let Some(dir) = std::env::var_os("AEGIS_FUZZ_EVIDENCE_DIR") {
        let dir = std::path::Path::new(&dir);
        if std::fs::create_dir_all(dir).is_ok() {
            let _ = std::fs::write(dir.join("fuzz-chrome-profile.txt"), &line);
        }
    }
    assert_eq!(slow, 0, "chrome profile parser had a call slower than 5s");
}
