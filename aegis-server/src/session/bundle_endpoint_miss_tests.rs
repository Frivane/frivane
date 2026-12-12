//! The bounded per-source miss journal under saturation.
use super::*;
use std::net::IpAddr;

fn ledger(tracked_peers: usize) -> MissLedger {
    MissLedger::new(BundleAdmissionLimits {
        tracked_peers,
        ..BundleAdmissionLimits::default()
    })
}

fn source(address: &str) -> Source {
    Source::of(address.parse().unwrap())
}

#[test]
fn a_journal_full_of_other_sources_admits_an_unknown_one() {
    let now = Instant::now();
    let mut ledger = ledger(MAX_TRACKED_BUNDLE_PEERS);
    for index in 0..2 * MAX_TRACKED_BUNDLE_PEERS as u32 {
        let ip = IpAddr::from((0xc612_0000 + index).to_be_bytes());
        assert!(ledger.charge(Source::of(ip), now), "source {index}");
    }
    assert_eq!(ledger.history.len(), MAX_TRACKED_BUNDLE_PEERS);
    assert!(
        ledger.charge(source("203.0.113.25"), now),
        "a first attempt must not be refused because others filled the journal"
    );
    ledger.history.assert_consistent();
}

#[test]
fn one_ipv6_prefix_shares_one_budget() {
    let now = Instant::now();
    let mut ledger = ledger(MAX_TRACKED_BUNDLE_PEERS);
    for index in 0..MAX_CANONICAL_MISSES_PER_PEER {
        assert!(ledger.charge(source(&format!("2001:db8:1:2::{index:x}")), now));
    }
    assert!(!ledger.charge(source("2001:db8:1:2:ffff::1"), now));
    assert!(ledger.charge(source("2001:db8:1:3::1"), now));
    assert_eq!(ledger.history.len(), 2);
}

/// A spent budget outlives pressure from sources that still have budget, and
/// returns with the end of its window.
#[test]
fn a_spent_source_stays_refused_under_pressure_until_its_window_ends() {
    let start = Instant::now();
    let mut ledger = ledger(8);
    let guesser = source("203.0.113.66");
    for _ in 0..MAX_CANONICAL_MISSES_PER_PEER {
        assert!(ledger.charge(guesser, start));
    }
    for index in 0..64u8 {
        assert!(ledger.charge(Source::of([198, 51, 100, index].into()), start));
    }
    assert!(!ledger.charge(guesser, start));
    assert!(!ledger.charge(
        guesser,
        start + CANONICAL_MISS_WINDOW - Duration::from_millis(1)
    ));
    assert!(ledger.charge(guesser, start + CANONICAL_MISS_WINDOW));
}

#[test]
fn clients_behind_a_first_hop_do_not_share_one_budget() {
    let now = Instant::now();
    let mut ledger = ledger(8);
    let hop = Source::FirstHop("198.51.100.7".parse().unwrap());
    for _ in 0..4 * MAX_CANONICAL_MISSES_PER_PEER {
        assert!(ledger.charge(hop, now));
    }
    assert_eq!(ledger.history.len(), 0);
}
