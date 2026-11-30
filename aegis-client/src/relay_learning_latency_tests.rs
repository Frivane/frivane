use super::*;

#[tokio::test]
async fn actual_relay_owner_long_lifetime_does_not_become_normal_learning_latency() {
    let witness = relay::latency_tests::actual_held_relay_outcome().await;
    let store = AsyncStateStore::ephemeral();
    let brain = Brain::new(0.0, vec!["legacy_tls".into()], store.clone());
    let key = StrategyKey::for_target(
        "203.0.113.51:443".parse().unwrap(),
        "latency.fixture.invalid",
        443,
        None,
        true,
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tx.send(witness.outcome).unwrap();
    drop(tx);
    let terminal = learn_relay_outcomes(&brain, &key, &mut rx).await.unwrap();
    assert_eq!(terminal.signal, aegis_core::signals::FailSignal::Success);
    let snapshot = store.snapshot().await;
    assert_eq!(snapshot.strategy_stats.len(), 1);
    let stats = snapshot.strategy_stats.values().next().unwrap();
    assert_eq!((stats.trials, stats.successes, stats.dpi_blocks), (1, 1, 0));
    assert!(
        stats.mean_latency_ms <= witness.first_reply_upper.as_millis() as f64 * 0.1,
        "actual normal learner must measure opening, not held session: mean={} phase_upper={:?}",
        stats.mean_latency_ms,
        witness.first_reply_upper
    );
}

/// One row written by an earlier build, where a relay success sample could
/// carry the full session lifetime. It has no `latency_semantics` field.
pub(crate) fn historical_lifetime_state(key: &StrategyKey) -> serde_json::Value {
    let hash = key.hash_key();
    let row = |mean_latency_ms: f64| {
        serde_json::json!({
            "trials": 10,
            "successes": 9,
            "degraded": 0,
            "freezes": 0,
            "timeouts": 0,
            "dpi_blocks": 1,
            "mean_latency_ms": mean_latency_ms,
            "mean_session_bytes": 900.0,
            "fitness_score": 0.8,
            "last_signal": null,
            "last_updated_unix_ms": 1_700_000_000_000u64
        })
    };
    serde_json::json!({
        "schema_version": 2,
        "strategy_stats": {
            format!("{hash}|grpc_stream"): row(45_000.0),
            format!("{hash}|passthrough"): row(180.0),
        }
    })
}

pub(crate) fn latency_row<'a>(
    snapshot: &'a aegis_core::StateSnapshot,
    key: &StrategyKey,
    strategy: &str,
) -> &'a aegis_core::state_v2::StrategyStatsV2 {
    snapshot
        .strategy_stats
        .get(&format!("{}|{strategy}", key.hash_key()))
        .unwrap_or_else(|| panic!("{strategy} row: {:?}", snapshot.strategy_stats.keys()))
}

pub(crate) fn assert_mean(stats: &aegis_core::state_v2::StrategyStatsV2, expected: f64, why: &str) {
    assert!(
        (stats.mean_latency_ms - expected).abs() < 1e-9,
        "{why}: mean_latency_ms={} expected={expected}",
        stats.mean_latency_ms
    );
}

pub(crate) fn assert_current_semantics(stats: &aegis_core::state_v2::StrategyStatsV2) {
    assert_eq!(
        serde_json::to_value(stats).unwrap()["latency_semantics"],
        serde_json::json!(1),
        "loaded rows carry the opening-only latency semantics"
    );
}

pub(crate) fn opening_outcome(opened_after: Option<std::time::Duration>) -> relay::RelayOutcome {
    let mut outcome = relay::RelayOutcome::from_attempt(
        TunnelTransportFamily::GrpcStream,
        &Ok(()),
        7,
        9,
        std::time::Duration::from_secs(30),
        std::time::Duration::from_secs(1),
    );
    outcome.timing.opened_after = opened_after;
    outcome
}

async fn learn_one(brain: &Brain, key: &StrategyKey, outcome: relay::RelayOutcome) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tx.send(outcome).unwrap();
    drop(tx);
    learn_relay_outcomes(brain, key, &mut rx).await.unwrap();
}

#[tokio::test]
async fn historical_relay_lifetime_mean_is_migrated_and_missing_opening_never_becomes_zero() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let key = StrategyKey::for_target(
        "203.0.113.52:443".parse().unwrap(),
        "historical-latency.example.invalid",
        443,
        Some("historical-latency.example.invalid"),
        true,
    );
    std::fs::write(
        &path,
        serde_json::to_vec(&historical_lifetime_state(&key)).unwrap(),
    )
    .unwrap();

    // The actual load path migrates the old relay mean and nothing else.
    let store = AsyncStateStore::load(path).await.unwrap();
    let loaded = store.snapshot().await;
    let relay_row = latency_row(&loaded, &key, "grpc_stream");
    assert_mean(relay_row, 0.0, "a legacy lifetime mean is invalidated");
    assert_eq!(
        (relay_row.trials, relay_row.successes, relay_row.dpi_blocks),
        (10, 9, 1)
    );
    assert!((relay_row.fitness_score - 0.8).abs() < 1e-12);
    assert!((relay_row.mean_session_bytes - 900.0).abs() < 1e-12);
    assert_current_semantics(relay_row);
    let direct_row = latency_row(&loaded, &key, "passthrough");
    assert_mean(direct_row, 180.0, "unrelated direct learning is preserved");
    assert_eq!((direct_row.trials, direct_row.successes), (10, 9));
    assert_current_semantics(direct_row);

    let brain = Brain::new(0.0, vec!["grpc_stream".into()], store.clone());
    // A measured opening is the first comparable sample; 45 s never mixes in.
    learn_one(
        &brain,
        &key,
        opening_outcome(Some(std::time::Duration::from_millis(200))),
    )
    .await;
    let snapshot = store.snapshot().await;
    assert_mean(
        latency_row(&snapshot, &key, "grpc_stream"),
        20.0,
        "only the 200 ms opening",
    );

    // A success without an opening observation records the outcome but no
    // latency: not zero (18.0) and not the 30 s lifetime (3018.0).
    learn_one(&brain, &key, opening_outcome(None)).await;
    let snapshot = store.snapshot().await;
    let relay_row = latency_row(&snapshot, &key, "grpc_stream");
    assert_mean(relay_row, 20.0, "missing opening keeps the mean");
    assert_eq!((relay_row.trials, relay_row.successes), (12, 11));

    // A clean empty session stays neutral; a genuine error stays recorded.
    let before_empty = serde_json::to_value(store.snapshot().await).unwrap();
    learn_one(
        &brain,
        &key,
        relay::RelayOutcome::from_attempt(
            TunnelTransportFamily::GrpcStream,
            &Ok(()),
            0,
            0,
            std::time::Duration::from_secs(30),
            std::time::Duration::from_secs(1),
        ),
    )
    .await;
    assert_eq!(
        serde_json::to_value(store.snapshot().await).unwrap(),
        before_empty
    );
    learn_one(
        &brain,
        &key,
        relay::RelayOutcome::from_attempt(
            TunnelTransportFamily::GrpcStream,
            &Err(anyhow::Error::new(std::io::Error::from(
                std::io::ErrorKind::ConnectionReset,
            ))),
            3,
            0,
            std::time::Duration::from_millis(40),
            std::time::Duration::from_secs(1),
        ),
    )
    .await;
    let snapshot = store.snapshot().await;
    let relay_row = latency_row(&snapshot, &key, "grpc_stream");
    assert_eq!((relay_row.trials, relay_row.successes), (13, 11));
    assert_mean(relay_row, 20.0, "an error never changes the opening mean");
    assert_mean(
        latency_row(&snapshot, &key, "passthrough"),
        180.0,
        "relay outcomes never touch the direct row",
    );

    // A snapshot of the new semantics is loaded as-is: no second invalidation.
    let current = directory.path().join("current.json");
    std::fs::write(&current, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let reloaded = AsyncStateStore::load(current)
        .await
        .unwrap()
        .snapshot()
        .await;
    let relay_row = latency_row(&reloaded, &key, "grpc_stream");
    assert_mean(relay_row, 20.0, "a current snapshot keeps its opening mean");
    assert_current_semantics(relay_row);
}
