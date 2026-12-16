//! How long each kill-switch WFP transaction was open.
//!
//! An open WFP transaction (`FwpmTransactionBegin0` until commit or abort)
//! holds the filter engine lock. Other management sessions wait for it, so
//! the service keeps every transaction around filter additions and deletions
//! only, with no wait, sleep or network call inside. `windows_tunnel::firewall`
//! records each transaction here; the service writes the records to its path
//! event log and warns when one stayed open longer than [`HELD_LIMIT`]. The
//! table has no `windows-sys` dependency, so its tests run on every platform.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A transaction open longer than this is reported as a warning.
pub const HELD_LIMIT: Duration = Duration::from_millis(200);
/// Records kept until the service drains them; older ones are dropped.
pub const KEEP: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Committed,
    Aborted,
}

/// One finished transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldTransaction {
    pub label: &'static str,
    /// Wall clock when `FwpmTransactionBegin0` returned.
    pub begun_unix_ms: u64,
    /// Wall clock when the commit or abort returned.
    pub ended_unix_ms: u64,
    /// Time `FwpmTransactionBegin0` itself took (waiting for another session).
    pub waited: Duration,
    /// Time from begin to commit or abort, on the monotonic clock.
    pub held: Duration,
    pub outcome: Outcome,
}

impl HeldTransaction {
    pub fn too_long(&self) -> bool {
        self.held > HELD_LIMIT
    }
}

impl fmt::Display for HeldTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wfp transaction label={} begin={} end={} held_ms={} waited_ms={} {}",
            self.label,
            self.begun_unix_ms,
            self.ended_unix_ms,
            self.held.as_millis(),
            self.waited.as_millis(),
            match self.outcome {
                Outcome::Committed => "committed",
                Outcome::Aborted => "aborted",
            }
        )?;
        if self.too_long() {
            write!(f, " LONG")?;
        }
        Ok(())
    }
}

/// Bounded record of finished transactions.
pub struct TransactionLog(Mutex<VecDeque<HeldTransaction>>);

impl TransactionLog {
    pub const fn new() -> Self {
        Self(Mutex::new(VecDeque::new()))
    }

    pub fn record(&self, done: HeldTransaction) {
        let mut kept = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if kept.len() == KEEP {
            kept.pop_front();
        }
        kept.push_back(done);
    }

    /// Every record since the last drain, oldest first.
    pub fn drain(&self) -> Vec<HeldTransaction> {
        let mut kept = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        kept.drain(..).collect()
    }
}

impl Default for TransactionLog {
    fn default() -> Self {
        Self::new()
    }
}

/// Transactions of this process.
pub static LOG: TransactionLog = TransactionLog::new();

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Clock of one transaction: asked before begin, started once begin returned.
pub struct Timer {
    label: &'static str,
    asked: Instant,
    begun: Option<(Instant, u64)>,
}

impl Timer {
    /// Call right before `FwpmTransactionBegin0`.
    pub fn ask(label: &'static str) -> Self {
        Self {
            label,
            asked: Instant::now(),
            begun: None,
        }
    }

    /// Call right after `FwpmTransactionBegin0` succeeded.
    pub fn begun(&mut self) {
        self.begun = Some((Instant::now(), unix_ms()));
    }

    /// Call right after the commit or abort returned. A transaction that
    /// never began leaves no record.
    pub fn end(self, outcome: Outcome, log: &TransactionLog) {
        let Some((begun, begun_unix_ms)) = self.begun else {
            return;
        };
        log.record(HeldTransaction {
            label: self.label,
            begun_unix_ms,
            ended_unix_ms: unix_ms(),
            waited: begun.saturating_duration_since(self.asked),
            held: begun.elapsed(),
            outcome,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(label: &'static str, ms: u64) -> HeldTransaction {
        HeldTransaction {
            label,
            begun_unix_ms: 1_000,
            ended_unix_ms: 1_000 + ms,
            waited: Duration::ZERO,
            held: Duration::from_millis(ms),
            outcome: Outcome::Committed,
        }
    }

    #[test]
    fn a_transaction_open_past_the_limit_is_long() {
        assert!(!held("protection", 200).too_long());
        assert!(held("protection", 201).too_long());
        assert!(held("protection", 201)
            .to_string()
            .ends_with("committed LONG"));
        assert_eq!(
            held("live_permit", 12).to_string(),
            "wfp transaction label=live_permit begin=1000 end=1012 held_ms=12 waited_ms=0 committed"
        );
    }

    #[test]
    fn the_timer_measures_from_begin_to_end() {
        let log = TransactionLog::new();
        let mut timer = Timer::ask("protection");
        std::thread::sleep(Duration::from_millis(30));
        timer.begun();
        std::thread::sleep(Duration::from_millis(250));
        timer.end(Outcome::Aborted, &log);
        let [done] = log.drain()[..] else {
            panic!("one record expected")
        };
        assert_eq!(done.label, "protection");
        assert_eq!(done.outcome, Outcome::Aborted);
        assert!(done.waited >= Duration::from_millis(30));
        assert!(done.held >= Duration::from_millis(250), "{:?}", done.held);
        assert!(done.too_long());
        assert!(done.ended_unix_ms >= done.begun_unix_ms + 250);
    }

    #[test]
    fn a_begin_that_failed_leaves_no_record() {
        let log = TransactionLog::new();
        Timer::ask("disconnect").end(Outcome::Aborted, &log);
        assert!(log.drain().is_empty());
    }

    #[test]
    fn the_log_keeps_the_newest_records_and_drain_empties_it() {
        let log = TransactionLog::new();
        for ms in 0..(KEEP as u64 + 5) {
            log.record(held("protection", ms));
        }
        let kept = log.drain();
        assert_eq!(kept.len(), KEEP);
        assert_eq!(kept[0].held, Duration::from_millis(5));
        assert!(log.drain().is_empty());
    }
}
