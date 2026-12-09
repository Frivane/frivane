use super::privacy::tests::Capture;
use super::PrivateEventFormat;
use aegis_explain::{emit, Decision, Metrics, Module, Reason};
use std::sync::{Arc, Mutex};

#[test]
fn explain_private_formatter_keeps_closed_decisions_without_span_or_address() {
    const CHILD: &str = "AEGIS_PRIVATE_EXPLAIN_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "runtime_event_stream::explain_tests::explain_private_formatter_keeps_closed_decisions_without_span_or_address"])
            .env(CHILD, "1").env("RUST_LOG", "aegis::explain=info").output().unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        return;
    }
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(bytes.clone());
    let subscriber = tracing_subscriber::fmt()
        .event_format(PrivateEventFormat)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!(
            "private-context",
            address = "192.0.2.19",
            sni = "private.example"
        );
        let _entered = span.enter();
        emit(
            Module::Carrier,
            Decision::Cooldown,
            Reason::DialTimeout,
            Metrics {
                index: 1,
                duration_ms: 5000,
                ..Metrics::default()
            },
        );
        tracing::info!(target: "aegis::explain", module = "192.0.2.19", decision = "private.example",
            reason = "private.example", index = 2130706433u64, secret = "private-key", "private message");
        tracing::info!(target: "untrusted_dependency", module = "carrier_failover", decision = "cooldown",
            reason = "dial_timeout", index = 1u64);
    });
    let output = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
    for forbidden in [
        "192.0.2.19",
        "private.example",
        "private-key",
        "private message",
        "2130706433",
    ] {
        assert!(!output.contains(forbidden), "{output}");
    }
    let rows: Vec<serde_json::Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["target"], "aegis::explain");
    assert_eq!(rows[0]["module"], "carrier_failover");
    assert_eq!(rows[0]["reason"], "dial_timeout");
    assert_eq!(rows[0]["duration_ms"], 5000);
    assert_eq!(rows[0]["diagnostics"], "private");
    assert!(rows[0]["ts_unix_ms"].as_u64().unwrap() > 0);
    assert!(rows[1].get("reason").is_none());
    assert!(rows[2].get("reason").is_none());
}
