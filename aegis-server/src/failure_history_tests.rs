use super::*;
use std::net::IpAddr;

const WINDOW: Duration = Duration::from_secs(60);

fn source(index: u32) -> Source {
    Source::of(IpAddr::from((0xc612_0000 + index).to_be_bytes()))
}

fn history(capacity: usize, threshold: u32) -> FailureHistory {
    FailureHistory::new(Limits {
        capacity,
        threshold,
        window: WINDOW,
    })
}

#[test]
fn a_full_history_drops_the_oldest_source_below_the_threshold_first() {
    let mut history = history(3, 2);
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    // The oldest entry of all reached the threshold and must outlive the rest.
    history.record(source(0), at(0));
    history.record(source(0), at(0));
    history.record(source(1), at(1));
    history.record(source(2), at(2));
    let recorded = history.record(source(3), at(3));
    assert_eq!(
        recorded,
        Recorded {
            count: 1,
            evicted: true
        }
    );
    assert!(history.reached(source(0)));
    assert_eq!(history.count(source(1)), 0, "oldest below the threshold");
    assert_eq!(history.count(source(2)), 1);
    assert_eq!(history.count(source(3)), 1);
    history.assert_consistent();
}

#[test]
fn a_history_full_of_bans_replaces_the_oldest_ban() {
    let mut history = history(2, 1);
    let start = Instant::now();
    for index in 0..3 {
        history.record(source(index), start + Duration::from_secs(u64::from(index)));
    }
    assert!(!history.reached(source(0)));
    assert!(history.reached(source(1)) && history.reached(source(2)));
    history.assert_consistent();
}

#[test]
fn failures_of_a_tracked_source_never_evict_and_never_extend_the_window() {
    let mut history = history(2, 3);
    let start = Instant::now();
    history.record(source(0), start);
    history.record(source(1), start);
    for seconds in 1..10 {
        let recorded = history.record(source(1), start + Duration::from_secs(seconds));
        assert!(!recorded.evicted);
    }
    assert_eq!(history.count(source(0)), 1);
    assert!(history.reached(source(1)));
    history.prune(start + WINDOW - Duration::from_nanos(1));
    assert_eq!(history.len(), 2);
    history.prune(start + WINDOW);
    assert_eq!(history.len(), 0);
    history.assert_consistent();
}

#[test]
fn a_forgiven_failure_lifts_the_threshold_and_leaves_no_empty_entry() {
    let mut history = history(2, 2);
    let start = Instant::now();
    history.record(source(0), start);
    history.record(source(0), start);
    assert!(history.reached(source(0)));
    history.forgive(source(0));
    assert!(!history.reached(source(0)));
    history.assert_consistent();
    history.forgive(source(0));
    history.forgive(source(0));
    assert_eq!(history.len(), 0);
    history.assert_consistent();
}

#[test]
fn a_count_at_its_maximum_saturates_instead_of_lifting_the_threshold() {
    let mut history = history(2, 2);
    let started = Instant::now();
    history.set(
        source(0),
        Entry {
            count: u32::MAX,
            started,
        },
    );
    assert_eq!(history.record(source(0), started).count, u32::MAX);
    assert!(history.reached(source(0)));
}
