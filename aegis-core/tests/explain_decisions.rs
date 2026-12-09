use aegis_core::brain::carrier_failover::{
    CarrierFailover, CarrierFailoverSettings, CarrierOutcome, CarrierSignal, NetworkKey,
};
use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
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
fn explain_actual_cooldown_trial_recovery_and_network_memory_without_identity() {
    std::env::set_var("RUST_LOG", "aegis::explain=info");
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let now = Instant::now();
        let network = NetworkKey::derive(&[7; 32], &[b"private-router.example", b"192.0.2.19"]);
        let mut controller = CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();
        assert_eq!(controller.plan(network, now).order, vec![0, 1]);
        controller.record(
            network,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialTimeout),
            now,
        );
        assert_eq!(controller.plan(network, now).order, vec![1, 0]);
        let later = now + Duration::from_secs(6);
        assert_eq!(controller.plan(network, later).trial, Some(0));
        let parallel = controller.plan(network, later);
        assert_eq!(parallel.trial, None);
        assert_eq!(parallel.order, vec![1, 0]);
        controller.record(network, 0, CarrierOutcome::Opened, later);
        let memory = controller.export_memory(later).unwrap();
        let mut restored = CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();
        restored.import_memory(&memory, later).unwrap();
        assert_eq!(restored.plan(network, later).order[0], 0);
    });
    let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    for code in [
        "profile_order",
        "dial_timeout",
        "cooldown_active",
        "cooldown_expired",
        "probe_in_flight",
        "recovered",
        "memory_valid",
        "startup_memory",
    ] {
        assert!(output.contains(code), "missing {code}: {output}");
    }
    for forbidden in ["private-router", "192.0.2.19", "network=", "salt=", "key="] {
        assert!(!output.contains(forbidden), "identity escaped: {output}");
    }
}

#[test]
fn explain_brain_signals_and_recent_selection_never_include_destination_or_strategy() {
    use aegis_core::{
        brain::recent_routes::RecentRoutesSettings, signals::FailSignal, state_v2::AsyncStateStore,
        Brain, StrategyKey,
    };
    std::env::set_var("RUST_LOG", "aegis::explain=info");
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let key = StrategyKey::for_target(
                    "192.0.2.19:443".parse().unwrap(),
                    "private.example",
                    443,
                    Some("private.example"),
                    true,
                );
                let brain = Brain::new(
                    0.0,
                    vec!["private-strategy.example".into()],
                    AsyncStateStore::ephemeral(),
                );
                assert_eq!(
                    brain
                        .select_order_trace(&key)
                        .await
                        .reward_selected_order
                        .len(),
                    1
                );
                brain
                    .record_signal(
                        &key,
                        "private-strategy.example",
                        FailSignal::SessionFreeze {
                            bytes_before_stall: 16384,
                        },
                        Some(3000),
                        16384,
                    )
                    .await;
                brain
                    .record_signal(
                        &key,
                        "private-strategy.example",
                        FailSignal::ThroughputCollapse,
                        Some(800),
                        32768,
                    )
                    .await;
                let recent: RecentRoutesSettings = serde_json::from_str(
                    r#"{"window_ms":10000,"max_observations":8,"diversity_penalty":0.0}"#,
                )
                .unwrap();
                let brain = brain.with_recent_routes(Some(&recent)).unwrap();
                brain.select_order_trace(&key).await;
            });
    });
    let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    for code in [
        "contextual_ucb",
        "recent_routes",
        "recent_window",
        "session_freeze",
        "throughput_collapse",
    ] {
        assert!(output.contains(code), "missing {code}: {output}");
    }
    for forbidden in ["192.0.2.19", "private.example", "private-strategy"] {
        assert!(!output.contains(forbidden), "destination escaped: {output}");
    }
}
