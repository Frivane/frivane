use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn key(tag: u8) -> NetworkKey {
    NetworkKey::derive(&[tag; 32], &[b"synthetic-access-network"])
}

#[test]
fn restart_tries_remembered_success_once_then_preserves_recovery() {
    let now = Instant::now();
    let mut before = CarrierFailover::new(Default::default(), 3).unwrap();
    before.record(
        key(1),
        0,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        now,
    );
    before.record(key(1), 1, CarrierOutcome::Opened, now);
    let bytes = before.export_memory_at(now, wall()).unwrap();
    let mut after = CarrierFailover::new(Default::default(), 3).unwrap();
    let later = wall() + Duration::from_secs(10);
    after.import_memory_at(&bytes, now, later).unwrap();
    let first = after.plan(key(1), now);
    assert_eq!(first.order, vec![1, 0, 2]);
    assert_eq!(first.trial, None);
    let recovery = after.plan(key(1), now);
    assert_eq!(recovery.order, vec![0, 1, 2]);
    assert_eq!(recovery.trial, Some(0));
    assert_eq!(after.plan(key(1), now).order, vec![1, 2, 0]);
    assert_eq!(after.plan(key(2), now).order, vec![0, 1, 2]);
}

#[test]
fn downtime_consumes_ttl_and_does_not_restart_the_cooldown() {
    let now = Instant::now();
    let mut before = CarrierFailover::new(Default::default(), 2).unwrap();
    before.record(
        key(1),
        0,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        now,
    );
    let bytes = before.export_memory_at(now, wall()).unwrap();
    let mut after = CarrierFailover::new(Default::default(), 2).unwrap();
    after
        .import_memory_at(&bytes, now, wall() + Duration::from_secs(3))
        .unwrap();
    assert_eq!(
        after.state(key(1), 0, now),
        CarrierState::Cooling {
            remaining: Duration::from_secs(2),
        }
    );
    let expired = wall() + Duration::from_millis(MAX_MEMORY_AGE_MS + 1);
    after.import_memory_at(&bytes, now, expired).unwrap();
    assert_eq!(after.remembered_networks(), 0);
    assert_eq!(after.plan(key(1), now).order, vec![0, 1]);
}

#[test]
fn repeated_restarts_do_not_renew_old_networks_and_future_time_refuses() {
    let now = Instant::now();
    let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
    brain.record(key(1), 1, CarrierOutcome::Opened, now);
    let bytes = brain.export_memory_at(now, wall()).unwrap();
    let halfway = wall() + Duration::from_millis(MAX_MEMORY_AGE_MS / 2);
    brain.import_memory_at(&bytes, now, halfway).unwrap();
    let next = brain.export_memory_at(now, halfway).unwrap();
    brain
        .import_memory_at(
            &next,
            now,
            wall() + Duration::from_millis(MAX_MEMORY_AGE_MS + 1),
        )
        .unwrap();
    assert_eq!(brain.remembered_networks(), 0);
    assert!(brain
        .import_memory_at(&bytes, now, wall() - Duration::from_secs(1))
        .is_err());
}

#[test]
fn unknown_network_is_never_reused_after_restart() {
    let now = Instant::now();
    let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
    brain.record(NetworkKey::UNKNOWN, 1, CarrierOutcome::Opened, now);
    let bytes = brain.export_memory_at(now, wall()).unwrap();
    brain.import_memory_at(&bytes, now, wall()).unwrap();
    assert_eq!(brain.remembered_networks(), 0);
}

#[test]
fn a_new_failure_prevents_reusing_a_remembered_success() {
    let now = Instant::now();
    let mut before = CarrierFailover::new(Default::default(), 2).unwrap();
    before.record(key(1), 1, CarrierOutcome::Opened, now);
    before.record(
        key(1),
        1,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        now,
    );
    let bytes = before.export_memory_at(now, wall()).unwrap();
    let mut after = CarrierFailover::new(Default::default(), 2).unwrap();
    after.import_memory_at(&bytes, now, wall()).unwrap();
    assert_eq!(after.plan(key(1), now).order, vec![0, 1]);
    assert_eq!(
        after.last_signal(key(1), 1),
        Some(CarrierSignal::DialTimeout)
    );
}

/// Импорт не должен вычитать календарный простой из монотонной эпохи.
#[test]
fn restart_near_monotonic_epoch_keeps_age_preference_and_cooldown() {
    let saved = Instant::now();
    let mut before = CarrierFailover::new(Default::default(), 2).unwrap();
    before.record(
        key(1),
        0,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        saved,
    );
    before.record(key(1), 1, CarrierOutcome::Opened, saved);
    let bytes = before.export_memory_at(saved, wall()).unwrap();
    // Найти начало представимого диапазона, независимо от uptime площадки.
    let (mut low, mut high) = (0, u64::MAX);
    while low < high {
        let middle = low + (high - low) / 2 + 1;
        if saved.checked_sub(Duration::from_secs(middle)).is_some() {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    let boot = saved.checked_sub(Duration::from_secs(low)).unwrap();
    assert!(boot.checked_sub(Duration::from_secs(3)).is_none());
    let mut after = CarrierFailover::new(Default::default(), 2).unwrap();
    after
        .import_memory_at(&bytes, boot, wall() + Duration::from_secs(3))
        .unwrap();
    assert_eq!(after.active(key(1)), Some(1));
    assert_eq!(
        after.state(key(1), 0, boot),
        CarrierState::Cooling {
            remaining: Duration::from_secs(2),
        }
    );
    let next = after
        .export_memory_at(boot, wall() + Duration::from_secs(3))
        .unwrap();
    let snapshot: serde_json::Value = serde_json::from_slice(&next).unwrap();
    assert_eq!(snapshot["networks"][0]["age_ms"], 3000);
    assert_eq!(after.plan(key(1), boot).order, vec![1, 0]);
    let mut untouched = CarrierFailover::new(Default::default(), 2).unwrap();
    untouched
        .import_memory_at(
            &next,
            boot,
            wall() + Duration::from_millis(MAX_MEMORY_AGE_MS + 1),
        )
        .unwrap();
    assert_eq!(untouched.remembered_networks(), 0);
}

#[test]
fn confirmations_keep_the_startup_choice_until_traffic_then_recovery_resumes() {
    let now = Instant::now();
    let mut before = CarrierFailover::new(Default::default(), 2).unwrap();
    before.record(
        key(1),
        0,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        now,
    );
    before.record(key(1), 1, CarrierOutcome::Opened, now);
    let bytes = before.export_memory_at(now, wall()).unwrap();
    let mut after = CarrierFailover::new(Default::default(), 2).unwrap();
    after
        .import_memory_at(&bytes, now, wall() + Duration::from_secs(600))
        .unwrap();
    for _ in 0..2 {
        let confirmation = after.plan_confirmation(key(1), now);
        assert_eq!(confirmation.order, vec![1, 0]);
        assert_eq!(confirmation.trial, None);
        after.record(key(1), 1, CarrierOutcome::Opened, now);
    }
    let traffic = after.plan(key(1), now);
    assert_eq!(traffic.order, vec![1, 0]);
    assert_eq!(traffic.trial, None);
    let recovery = after.plan(key(1), now);
    assert_eq!(recovery.order, vec![0, 1]);
    assert_eq!(recovery.trial, Some(0));
}

#[test]
fn a_failed_startup_choice_is_not_reused_by_confirmation() {
    let now = Instant::now();
    let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
    brain.record(key(1), 1, CarrierOutcome::Opened, now);
    let bytes = brain.export_memory_at(now, wall()).unwrap();
    brain.import_memory_at(&bytes, now, wall()).unwrap();
    assert_eq!(brain.plan_confirmation(key(1), now).order, vec![1, 0]);
    brain.record(
        key(1),
        1,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        now,
    );
    assert_eq!(brain.plan_confirmation(key(1), now).order, vec![0, 1]);
}
