//! Причина исключения Geneva до вызова стратегии; без цели и capabilities dump.
use aegis_core::DirectTerminalReason;
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(super) fn filtered(id: &str, reason: &DirectTerminalReason) {
    if id != "geneva" || !aegis_explain::enabled() {
        return;
    }
    let reason = match reason {
        DirectTerminalReason::MissingRawCapability => Reason::RawCapabilityMissing,
        DirectTerminalReason::UnsupportedAddressFamily => Reason::AddressFamilyUnsupported,
        _ => return,
    };
    emit(
        Module::Geneva,
        Decision::Skipped,
        reason,
        Metrics::default(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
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
    fn geneva_refusal_explain_uses_real_requirements_without_destination() {
        const CHILD: &str = "AEGIS_GENEVA_EXPLAIN_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "direct::explain::tests::geneva_refusal_explain_uses_real_requirements_without_destination"])
                .env(CHILD, "1").env("RUST_LOG", "aegis::explain=info").output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
            return;
        }
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let writer = Capture(bytes.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter("off,aegis::explain=info")
            .event_format(crate::runtime_event_stream::PrivateEventFormat)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            use aegis_core::strategies::Strategy;
            let geneva =
                aegis_core::strategies::GenevaStrategy::from_dsl("[IP:ttl:64]-duplicate(,)-|")
                    .unwrap();
            let no_raw = aegis_core::raw_engine::RawCapabilities {
                ipv4_raw_send: false,
                ipv4_packet_capture: false,
                tcp_repair_query: false,
                ipv4_header_control: false,
                ipv4_fragmentation: false,
            };
            for destination in ["192.0.2.19:443", "[2001:db8::19]:443"] {
                let reason = geneva
                    .requirements()
                    .unsatisfied_reason(destination.parse().unwrap(), no_raw)
                    .unwrap();
                filtered(geneva.id(), &reason);
            }
        });
        let output = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        assert_eq!(output.lines().count(), 2);
        assert!(output.contains("missing_raw_capability"), "{output}");
        assert!(output.contains("unsupported_address_family"), "{output}");
        assert!(!output.contains("192.0.2.19"));
        assert!(!output.contains("2001:db8"));
    }
}
