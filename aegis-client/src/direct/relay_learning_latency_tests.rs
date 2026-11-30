use super::*;

#[tokio::test]
async fn actual_relay_owner_long_lifetime_does_not_become_hybrid_learning_latency() {
    let witness = relay::latency_tests::actual_held_relay_outcome().await;
    let store = aegis_core::AsyncStateStore::ephemeral();
    let brain = Brain::new(0.0, vec!["legacy_tls".into()], store.clone());
    let key = StrategyKey::for_target(
        "203.0.113.51:443".parse().unwrap(),
        "latency.fixture.invalid",
        443,
        None,
        true,
    );
    brain
        .record_hybrid_route_attempt(&key, HybridRouteFamily::RelayGrpc)
        .await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tx.send(witness.outcome).unwrap();
    drop(tx);
    assert!(learn_relay_handoff_outcomes(&brain, &key, &mut rx, &Ok(())).await);
    let snapshot = store.snapshot().await;
    assert_eq!(snapshot.strategy_stats.len(), 1);
    let stats = snapshot.strategy_stats.values().next().unwrap();
    assert_eq!((stats.trials, stats.successes, stats.dpi_blocks), (1, 1, 0));
    let route = snapshot.hybrid_route_stats.get(&key.hash_key()).unwrap();
    assert_eq!(
        (
            route.relay_attempts,
            route.relay_successes,
            route.relay_failures
        ),
        (1, 1, 0)
    );
    assert!(
        stats.mean_latency_ms <= witness.first_reply_upper.as_millis() as f64 * 0.1,
        "actual hybrid learner must measure opening, not held session: mean={} phase_upper={:?}",
        stats.mean_latency_ms,
        witness.first_reply_upper
    );
}

#[tokio::test]
async fn hybrid_consumer_migrates_historical_relay_mean_and_keeps_missing_opening_neutral() {
    use crate::relay_learning_latency_tests::{
        assert_current_semantics, assert_mean, historical_lifetime_state, latency_row,
        opening_outcome,
    };
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let key = StrategyKey::for_target(
        "203.0.113.53:443".parse().unwrap(),
        "historical-hybrid.example.invalid",
        443,
        Some("historical-hybrid.example.invalid"),
        true,
    );
    std::fs::write(
        &path,
        serde_json::to_vec(&historical_lifetime_state(&key)).unwrap(),
    )
    .unwrap();
    let store = aegis_core::AsyncStateStore::load(path).await.unwrap();
    let loaded = store.snapshot().await;
    assert_mean(
        latency_row(&loaded, &key, "grpc_stream"),
        0.0,
        "legacy hybrid relay lifetime mean is invalidated",
    );
    assert_current_semantics(latency_row(&loaded, &key, "grpc_stream"));
    assert_mean(
        latency_row(&loaded, &key, "passthrough"),
        180.0,
        "direct learning is preserved",
    );
    let brain = Brain::new(0.0, vec!["grpc_stream".into()], store.clone());
    for (opened_after, expected, why) in [
        (
            Some(std::time::Duration::from_millis(200)),
            20.0,
            "only the opening",
        ),
        (None, 20.0, "missing opening is neither zero nor lifetime"),
    ] {
        brain
            .record_hybrid_route_attempt(&key, HybridRouteFamily::RelayGrpc)
            .await;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        tx.send(opening_outcome(opened_after)).unwrap();
        drop(tx);
        assert!(learn_relay_handoff_outcomes(&brain, &key, &mut rx, &Ok(())).await);
        assert_mean(
            latency_row(&store.snapshot().await, &key, "grpc_stream"),
            expected,
            why,
        );
    }
    let snapshot = store.snapshot().await;
    let relay_row = latency_row(&snapshot, &key, "grpc_stream");
    assert_eq!((relay_row.trials, relay_row.successes), (12, 11));
    let route = snapshot.hybrid_route_stats.get(&key.hash_key()).unwrap();
    assert_eq!((route.relay_attempts, route.relay_successes), (2, 2));
    assert_mean(
        latency_row(&snapshot, &key, "passthrough"),
        180.0,
        "hybrid relay outcomes never touch the direct row",
    );
}
