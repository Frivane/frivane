//! Miss budgets of the bundle endpoint, per network source.
use super::BundleAdmissionLimits;
use crate::failure_history::{self, FailureHistory};
use crate::source_prefix::Source;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// Canonical attempts charged to one network source (IPv4 address or IPv6
/// /64) per window before any mutex wait or store I/O. Only a found,
/// redeemable token is refunded; authorization itself is never cached.
pub(super) const MAX_CANONICAL_MISSES_PER_PEER: u32 = 8;
pub(super) const CANONICAL_MISS_WINDOW: Duration = Duration::from_secs(60);
/// Bounded source history. When it is full, a new source replaces the oldest
/// one that still had budget left, and only then the oldest spent one. An
/// unknown source is never refused for that.
///
/// Replacement does not weaken the protection of the token. An attacker who
/// can push out 1024 sources already has 1024 separate budgets, and a token
/// is 256 random bits: at any request rate this relay can serve, a guess is
/// hopeless with or without the journal. What the journal bounds is store
/// work caused by one source. The work caused by all sources together is
/// bounded by `MAX_BUNDLE_TRANSACTIONS`, which does not depend on identity.
pub(super) const MAX_TRACKED_BUNDLE_PEERS: usize = 1024;

pub(super) struct MissLedger {
    pub(super) history: FailureHistory,
    budget: u32,
}

impl MissLedger {
    pub(super) fn new(limits: BundleAdmissionLimits) -> Self {
        Self {
            history: FailureHistory::new(failure_history::Limits {
                capacity: limits.tracked_peers,
                threshold: limits.misses_per_peer,
                window: limits.miss_window,
            }),
            budget: limits.misses_per_peer,
        }
    }

    /// The clients behind a first hop cannot be told apart, so one of them
    /// must not spend a budget for all. Their store work is still bounded by
    /// `MAX_BUNDLE_TRANSACTIONS`.
    pub(super) fn charge(&mut self, source: Source, now: Instant) -> bool {
        let now = now.into_std();
        self.history.prune(now);
        if self.budget == 0 {
            return false;
        }
        if matches!(source, Source::FirstHop(_)) {
            return true;
        }
        if self.history.reached(source) {
            return false;
        }
        self.history.record(source, now);
        true
    }
}

// Kept by default, including on cancellation. Refunded only for a refusal
// before any store work or for a token found redeemable.
pub(super) struct MissCharge {
    pub(super) ledger: Arc<std::sync::Mutex<MissLedger>>,
    pub(super) source: Source,
}

impl MissCharge {
    pub(super) fn refund(self) {
        if let Ok(mut ledger) = self.ledger.lock() {
            ledger.history.forgive(self.source);
        }
    }
}

#[cfg(test)]
#[path = "bundle_endpoint_miss_tests.rs"]
mod tests;
