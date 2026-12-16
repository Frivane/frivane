use super::super::{Brain, StrategyKey};
use crate::signals::classify::FailSignal;
use crate::state_v2::AsyncStateStore;

fn brain() -> Brain {
    Brain::new(
        0.0,
        vec!["https_ws".into(), "masque_derived".into()],
        AsyncStateStore::ephemeral(),
    )
}

fn site(host: &str) -> StrategyKey {
    StrategyKey::for_target("203.0.113.9:443".parse().unwrap(), host, 443, None, true)
}

/// Rows carry millisecond update times; keep outcomes apart in time.
async fn tick() {
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
}

async fn fail(brain: &Brain, host: &str, strategy: &str) {
    tick().await;
    brain
        .record_fail(&site(host), strategy, FailSignal::Timeout, 1500, 0)
        .await;
}

async fn carry(brain: &Brain, host: &str, strategy: &str) {
    tick().await;
    brain.record_success(&site(host), strategy, 40, 900).await;
}

#[tokio::test]
async fn a_failure_run_counts_across_sites_and_ends_with_a_success() {
    let brain = brain();
    carry(&brain, "a", "masque_derived").await;
    fail(&brain, "b", "masque_derived").await;
    fail(&brain, "c", "masque_derived").await;
    fail(&brain, "c", "masque_derived").await;
    let records = brain.strategy_records().await;
    let masque = records["masque_derived"];
    assert_eq!((masque.trials, masque.successes), (4, 1));
    assert_eq!(masque.failure_streak, 3, "{masque:?}");
    carry(&brain, "b", "masque_derived").await;
    assert_eq!(
        brain.strategy_records().await["masque_derived"].failure_streak,
        0
    );
}

#[tokio::test]
async fn the_epoch_cache_scans_once_and_keeps_every_later_outcome() {
    let brain = brain();
    carry(&brain, "a", "masque_derived").await;
    let first = brain.strategy_records_for_epoch(7).await;
    assert_eq!(first["masque_derived"].failure_streak, 0);
    for host in ["b", "c", "d"] {
        fail(&brain, host, "masque_derived").await;
    }
    // Same epoch: no new scan, yet the three failures are there.
    let cached = brain.strategy_records_for_epoch(7).await;
    assert_eq!(cached, brain.strategy_records().await);
    assert_eq!(cached["masque_derived"].failure_streak, 3);
    assert_eq!(cached["masque_derived"].trials, 4);
    // A site that failed before the family's last success fails again: the
    // run is one, not that site's three. The next epoch keeps the counted run.
    carry(&brain, "e", "masque_derived").await;
    fail(&brain, "d", "masque_derived").await;
    assert_eq!(
        brain.strategy_records_for_epoch(7).await["masque_derived"].failure_streak,
        1
    );
    let next = brain.strategy_records_for_epoch(8).await;
    assert_eq!(next["masque_derived"].failure_streak, 1, "{next:?}");
    assert_eq!(next["masque_derived"].trials, 6);
}

#[tokio::test]
async fn one_leading_trial_per_epoch_and_never_twice_for_a_strategy() {
    let brain = brain();
    assert!(brain.claim_lead_trial(1, "masque_derived"));
    assert!(
        !brain.claim_lead_trial(1, "grpc_stream"),
        "second trial in one epoch"
    );
    assert!(
        !brain.claim_lead_trial(2, "masque_derived"),
        "same strategy again"
    );
    assert!(brain.claim_lead_trial(2, "grpc_stream"));
    // Clones share the book.
    assert!(!brain.clone().claim_lead_trial(3, "grpc_stream"));
}
