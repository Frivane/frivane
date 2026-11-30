use crate::carrier_session::{load_memory, memory_file};
use crate::device_bundle_profile::{validate_profile, validate_profile_sfu_capability};
use crate::public_profile_file::MAX_PUBLIC_BYTES;
use aegis_core::brain::carrier_failover::{
    CarrierFailover, CarrierFailoverSettings, MAX_MEMORY_BYTES,
};
use proptest::prelude::*;
use std::time::{Duration, Instant};

fn runner() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 64,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Off)),
        ..proptest::test_runner::Config::default()
    }
}

fn exercise_profile(bytes: &[u8]) {
    let started = Instant::now();
    for parse in [validate_profile, validate_profile_sfu_capability] {
        if let Ok(profile) = parse(bytes) {
            let endpoints = profile
                .relay_endpoints
                .as_ref()
                .map(|pool| pool.len())
                .unwrap_or(0);
            assert!(endpoints <= 16);
            if let Some(program) = &profile.carrier_program {
                assert!(program.routes.len() <= 6);
            }
            assert!(profile.mode().is_ok());
        }
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    if bytes.len() as u64 > MAX_PUBLIC_BYTES {
        assert!(validate_profile(bytes).is_err());
    }
}

fn exercise_memory(bytes: &[u8], dir: &std::path::Path) {
    let mut controller =
        CarrierFailover::new(CarrierFailoverSettings::default(), 2).expect("controller");
    let started = Instant::now();
    let imported = controller.import_memory(bytes, Instant::now());
    assert!(started.elapsed() < Duration::from_secs(5));
    let cap = usize::from(controller.settings().max_networks);
    assert!(controller.remembered_networks() <= cap);
    if bytes.len() > MAX_MEMORY_BYTES {
        assert!(imported.is_err());
        assert_eq!(controller.remembered_networks(), 0);
    }
    let identity = [9u8; 32];
    let path = memory_file(dir, &identity);
    std::fs::write(&path, bytes).unwrap();
    let mut loaded =
        CarrierFailover::new(CarrierFailoverSettings::default(), 2).expect("controller");
    let started = Instant::now();
    let _ = load_memory(dir, &identity, &mut loaded, Instant::now());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(loaded.remembered_networks() <= cap);
}

proptest! {
    #![proptest_config(runner())]
    #[test]
    fn signed_profile_and_route_pool_bytes_stay_bounded(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096)
    ) {
        exercise_profile(&bytes);
    }
}

proptest! {
    #![proptest_config(runner())]
    #[test]
    fn brain_memory_bytes_stay_bounded(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048)
    ) {
        let dir = tempfile::tempdir().unwrap();
        exercise_memory(&bytes, dir.path());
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
    fn fill(&mut self, buf: &mut Vec<u8>, max_len: usize) {
        let len = match self.next() % 8 {
            0 => 0,
            1 => 1,
            2 => max_len,
            3 => max_len.saturating_add(1),
            _ => (self.next() as usize) % (max_len.min(4096) + 1),
        };
        buf.clear();
        buf.resize(len, 0);
        for byte in buf.iter_mut() {
            *byte = (self.next() & 0xff) as u8;
        }
    }
}

fn seconds() -> u64 {
    std::env::var("AEGIS_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(600)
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

fn drive(name: &str, max_len: usize, mut step: impl FnMut(&[u8])) {
    let seconds = seconds();
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut rng = Xor(0xB8A1_4000_0000_0001);
    let mut buf = Vec::new();
    let mut cases = 0u64;
    let mut slow = 0u64;
    let mut max_us = 0u128;
    while Instant::now() < deadline {
        rng.fill(&mut buf, max_len);
        let started = Instant::now();
        step(&buf);
        let us = started.elapsed().as_micros();
        max_us = max_us.max(us);
        if us > 5_000_000 {
            slow += 1;
            break;
        }
        cases += 1;
    }
    record(name, seconds, cases, max_us, slow);
}

#[test]
#[ignore = "ten-minute untrusted-input campaign"]
fn untrusted_signed_profile_campaign() {
    const SEED: &[u8] = br#"{"schema":"aegis_device_bundle_v4","product_mode":"full-wide-tun","udp":true,"relay_server":"127.0.0.1:443","outer_server_name":"relay.test","inner_server_name":"origin.test","relay_endpoints":[{"server":"127.0.0.1:443","server_name":"relay.test"},{"server":"127.0.0.2:443","server_name":"edge.test"}],"carrier_program":{"routes":[{"channel":"direct_h2","endpoint_index":0},{"channel":"direct_h2","endpoint_index":1}]},"enrollment":{"protocol":"aegis-enrollment-v1","authority_server":"127.0.0.1:8443","outer_server_name":"authority.test","inner_server_name":"issuer.test","automatic_renewal":true,"renewal_policy":"same-key-v1"}}"#;
    drive("signed-profile", MAX_PUBLIC_BYTES as usize, |bytes| {
        let mut mixed = bytes.to_vec();
        if bytes.len() > 16 && bytes[0].is_multiple_of(2) {
            mixed.splice(0..0, SEED.iter().copied());
            mixed.truncate(MAX_PUBLIC_BYTES as usize + 1);
            if !mixed.is_empty() {
                let index = usize::from(bytes[1]) % mixed.len();
                mixed[index] ^= bytes[2];
            }
        }
        exercise_profile(&mixed);
    });
}

#[test]
#[ignore = "ten-minute untrusted-input campaign"]
fn untrusted_brain_memory_campaign() {
    let dir = tempfile::tempdir().unwrap();
    drive("brain-memory", MAX_MEMORY_BYTES, |bytes| {
        exercise_memory(bytes, dir.path());
    });
}
