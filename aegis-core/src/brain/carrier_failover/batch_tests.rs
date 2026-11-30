//! Failures of attempts that were under way together.

use super::*;

fn controller() -> CarrierFailover {
    CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap()
}

fn seconds(value: u64) -> Duration {
    Duration::from_secs(value)
}

fn rest(controller: &CarrierFailover, now: Instant) -> Option<Duration> {
    match controller.state(NetworkKey::UNKNOWN, 0, now) {
        CarrierState::Cooling { remaining } => Some(remaining),
        _ => None,
    }
}

const TIMEOUT: CarrierOutcome = CarrierOutcome::Failed(CarrierSignal::DialTimeout);
const FREEZE: CarrierOutcome = CarrierOutcome::Failed(CarrierSignal::SessionFreeze);

#[test]
fn a_batch_of_failures_rests_the_carrier_once() {
    let mut controller = controller();
    let started = Instant::now();
    for index in 0..8 {
        // The members of one batch fail within moments of each other.
        let now = started + seconds(4) + Duration::from_millis(index);
        let transitions = controller.record_attempt(NetworkKey::UNKNOWN, 0, started, TIMEOUT, now);
        assert_eq!(
            transitions.len(),
            usize::from(index == 0),
            "failure {index}"
        );
    }
    assert_eq!(
        rest(&controller, started + seconds(4)),
        Some(seconds(5)),
        "eight failures of one batch"
    );
}

#[test]
fn failures_one_after_another_follow_the_schedule_to_the_ceiling() {
    let mut controller = controller();
    let mut now = Instant::now();
    let mut rests = Vec::new();
    for _ in 0..8 {
        let started = now;
        now += seconds(4);
        controller.record_attempt(NetworkKey::UNKNOWN, 0, started, TIMEOUT, now);
        let remaining = rest(&controller, now).unwrap();
        rests.push(remaining.as_secs());
        now += remaining + seconds(1);
    }
    assert_eq!(rests, [5, 10, 20, 40, 80, 160, 300, 300]);
}

#[test]
fn an_attempt_begun_during_the_rest_is_a_new_failure() {
    let mut controller = controller();
    let opened = Instant::now() + seconds(4);
    controller.record_attempt(NetworkKey::UNKNOWN, 0, opened - seconds(4), TIMEOUT, opened);
    // Every carrier rests: the attempt is made as the last resort.
    let now = opened + seconds(2);
    controller.record_attempt(NetworkKey::UNKNOWN, 0, opened, TIMEOUT, now);
    assert_eq!(rest(&controller, now), Some(seconds(10)));
}

#[test]
fn a_late_member_of_the_batch_neither_releases_a_trial_nor_reopens_a_recovered_carrier() {
    let mut controller = controller();
    let started = Instant::now();
    let opened = started + seconds(4);
    controller.record_attempt(NetworkKey::UNKNOWN, 0, started, TIMEOUT, opened);
    let later = opened + seconds(6);
    assert_eq!(controller.plan(NetworkKey::UNKNOWN, later).trial, Some(0));
    assert!(controller
        .record_attempt(NetworkKey::UNKNOWN, 0, started, TIMEOUT, later)
        .is_empty());
    assert_eq!(
        controller.state(NetworkKey::UNKNOWN, 0, later),
        CarrierState::TrialInFlight
    );
    controller.record_attempt(NetworkKey::UNKNOWN, 0, later, CarrierOutcome::Opened, later);
    controller.record_attempt(NetworkKey::UNKNOWN, 0, started, TIMEOUT, later);
    assert_eq!(
        controller.state(NetworkKey::UNKNOWN, 0, later),
        CarrierState::Closed
    );
    // A failure begun after the recovery starts the schedule again.
    let now = later + seconds(4);
    controller.record_attempt(NetworkKey::UNKNOWN, 0, later, TIMEOUT, now);
    assert_eq!(rest(&controller, now), Some(seconds(5)));
}

#[test]
fn streams_of_one_frozen_connection_rest_the_carrier_once_and_a_later_freeze_counts() {
    let mut controller = controller();
    let started = Instant::now();
    let frozen = started + seconds(30);
    for _ in 0..8 {
        controller.record_attempt(NetworkKey::UNKNOWN, 0, started, FREEZE, frozen);
    }
    assert_eq!(rest(&controller, frozen), Some(seconds(5)));
    // The rest is over. Sessions open since before it freeze now: news.
    let later = frozen + seconds(60);
    for _ in 0..2 {
        controller.record_attempt(NetworkKey::UNKNOWN, 0, started, FREEZE, later);
    }
    assert_eq!(rest(&controller, later), Some(seconds(10)));
}

#[test]
fn networks_keep_separate_batches() {
    let mut controller = controller();
    let home = NetworkKey::derive(&[1; 32], &[b"home"]);
    let started = Instant::now();
    let now = started + seconds(4);
    controller.record_attempt(home, 0, started, TIMEOUT, now);
    let transitions = controller.record_attempt(NetworkKey::UNKNOWN, 0, started, TIMEOUT, now);
    assert_eq!(transitions.len(), 1);
}
