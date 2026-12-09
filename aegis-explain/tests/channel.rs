use aegis_explain::{emit, Decision, Metrics, Module, Reason};
use std::io::Write;
use std::sync::{Arc, Mutex};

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
fn explain_channel_requires_explicit_target_and_never_accepts_address_text() {
    const CHILD: &str = "AEGIS_EXPLAIN_TEST_CHILD";
    if let Ok(mode) = std::env::var(CHILD) {
        assert_eq!(
            aegis_explain::enabled(),
            mode == "enabled",
            "explicit target gate"
        );
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let writer = Capture(bytes.clone());
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            if mode == "enabled" {
                assert!(tracing::enabled!(target: "aegis::explain", tracing::Level::INFO));
            }
            emit(
                Module::Quic,
                Decision::Prepared,
                Reason::ChromeRecipe,
                Metrics {
                    count: 157,
                    ..Metrics::default()
                },
            );
        });
        let output = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        if mode == "enabled" {
            assert_eq!(output.lines().count(), 1, "one decision, one line");
            for field in ["aegis::explain", "quic", "prepared", "chrome_recipe", "157"] {
                assert!(output.contains(field), "missing {field}: {output}");
            }
        } else {
            assert!(output.is_empty(), "default must be quiet: {output}");
        }
        return;
    }
    for (mode, filter) in [
        ("default", ""),
        ("global_info", "info"),
        ("disabled", "aegis::explain=off"),
        ("enabled", "aegis::explain=info"),
    ] {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "explain_channel_requires_explicit_target_and_never_accepts_address_text",
            ])
            .env(CHILD, mode)
            .env("RUST_LOG", filter)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&child.stdout)
        );
    }
}
