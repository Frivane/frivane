//! Bounded per-source failure counts, shared by the authentication limiter
//! and the bundle miss journal.
//!
//! A source that is not tracked has no recorded failures, so callers admit
//! it: a full history never turns into a refusal. When a new source must be
//! recorded and the history is full, one entry is dropped. Entries below the
//! threshold go first, oldest first, and only then the oldest entry that
//! reached it. A flood of one-off sources therefore pushes out other one-off
//! sources before it can lift a ban. Both indexes hold at most one key per
//! entry, so every operation costs O(log capacity) plus the expired entries
//! it removes.
use crate::source_prefix::Source;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub capacity: usize,
    pub threshold: u32,
    /// Counted from the first failure; later failures do not extend it.
    pub window: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    count: u32,
    started: Instant,
}

/// What one recorded failure did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub count: u32,
    /// Another source was dropped to make room.
    pub evicted: bool,
}

pub(crate) struct FailureHistory {
    limits: Limits,
    entries: HashMap<Source, Entry>,
    below: BTreeSet<(Instant, Source)>,
    reached: BTreeSet<(Instant, Source)>,
}

impl FailureHistory {
    pub(crate) fn new(limits: Limits) -> Self {
        assert!(limits.capacity > 0);
        Self {
            limits,
            entries: HashMap::new(),
            below: BTreeSet::new(),
            reached: BTreeSet::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn count(&self, source: Source) -> u32 {
        self.entries.get(&source).map_or(0, |entry| entry.count)
    }

    /// The source is tracked and at or above the threshold.
    pub(crate) fn reached(&self, source: Source) -> bool {
        self.entries
            .get(&source)
            .is_some_and(|entry| entry.count >= self.limits.threshold)
    }

    pub(crate) fn prune(&mut self, now: Instant) {
        let window = self.limits.window;
        for index in [&mut self.below, &mut self.reached] {
            while let Some((started, source)) = index.first().copied() {
                if now.saturating_duration_since(started) < window {
                    break;
                }
                index.pop_first();
                self.entries.remove(&source);
            }
        }
    }

    pub(crate) fn record(&mut self, source: Source, now: Instant) -> Recorded {
        self.prune(now);
        let evicted = !self.entries.contains_key(&source)
            && self.entries.len() >= self.limits.capacity
            && self.evict();
        let entry = self.entries.get(&source).copied().unwrap_or(Entry {
            count: 0,
            started: now,
        });
        let count = entry.count.saturating_add(1);
        self.set(source, Entry { count, ..entry });
        Recorded { count, evicted }
    }

    /// Take back one recorded failure. A source without failures is dropped.
    pub(crate) fn forgive(&mut self, source: Source) {
        let Some(entry) = self.entries.get(&source).copied() else {
            return;
        };
        self.set(
            source,
            Entry {
                count: entry.count.saturating_sub(1),
                ..entry
            },
        );
    }

    fn set(&mut self, source: Source, entry: Entry) {
        if let Some(old) = self.entries.remove(&source) {
            self.below.remove(&(old.started, source));
            self.reached.remove(&(old.started, source));
        }
        if entry.count == 0 {
            return;
        }
        self.entries.insert(source, entry);
        let index = if entry.count >= self.limits.threshold {
            &mut self.reached
        } else {
            &mut self.below
        };
        index.insert((entry.started, source));
    }

    fn evict(&mut self) -> bool {
        let victim = self.below.pop_first().or_else(|| self.reached.pop_first());
        victim.is_some_and(|(_, source)| self.entries.remove(&source).is_some())
    }

    #[cfg(test)]
    pub(crate) fn assert_consistent(&self) {
        assert!(self.entries.len() <= self.limits.capacity);
        assert_eq!(self.entries.len(), self.below.len() + self.reached.len());
    }
}

#[cfg(test)]
#[path = "failure_history_tests.rs"]
mod tests;
