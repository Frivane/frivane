//! Finite explanation codes carry no server or network identity.
use aegis_core::brain::carrier_failover::{CarrierFailover, CarrierFailoverSettings, NetworkKey};
use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn quic_v2_explains_control_probe_and_network_memory_without_addresses() {
    const CHILD: &str = "AEGIS_QUIC_V2_EXPLAIN_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "quic_v2_explains_control_probe_and_network_memory_without_addresses",
            ])
            .env(CHILD, "1")
            .env("RUST_LOG", "aegis::explain=info")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(bytes.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let mut brain = CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();
        let key = NetworkKey::from_bytes([93; 16]);
        let now = Instant::now();
        brain.quic_v1_result(key, 0, true, now);
        brain.quic_v1_result(key, 0, true, now);
        brain.quic_v2_select(key, 0, true, true, 2, true, now);
        brain.quic_v2_result(key, 0, true, now);
        brain.quic_v2_select(key, 0, true, true, 2, false, now);
    });
    let output = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
    assert_eq!(output.lines().count(), 3);
    for reason in [
        "quic_v1_blocked_h2_ok",
        "quic_v2_probe",
        "quic_v2_remembered",
    ] {
        let line = output.lines().find(|line| line.contains(reason)).unwrap();
        assert!(line.contains("decision=\"selected\""));
        assert!(line.contains("module=\"brain\""));
    }
    for forbidden in ["server", "address", "network_key", "5d5d", "192.0.2."] {
        assert!(!output.contains(forbidden), "unexpected field {forbidden}");
    }
}
