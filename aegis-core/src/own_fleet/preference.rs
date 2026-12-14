//! Which server of the fleet to try first: the fastest measured one, with
//! hysteresis so that two servers of similar speed do not alternate.
//!
//! A sample is the time from the start of an attempt to device
//! authentication on that server. Only real openings are measured; there is
//! no background probing. The choice applies to the next cycle only: an open
//! session never moves because another server became faster.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Samples needed before a server may take over from the current one.
pub const MIN_SAMPLES: u32 = 3;
/// The newcomer must be at least this much faster, relative...
pub const MIN_GAIN_PERCENT: u64 = 25;
/// ...and absolute, so that a 4 ms against 6 ms difference never moves.
pub const MIN_GAIN_MICROS: u64 = 15_000;
/// No voluntary move earlier than this after the previous one.
pub const HOLD_SECS: u64 = 600;
/// Older samples say nothing about today's network.
pub const STALE_SECS: u64 = 3_600;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    /// Exponential average, weight 1/4 for the newest sample.
    average_micros: u64,
    count: u32,
    at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preference {
    samples: BTreeMap<String, Sample>,
    current: Option<String>,
    moved_at: u64,
}

impl Preference {
    /// A successful opening on `id` took `micros`. Opening on a server other
    /// than the current one (failover) makes it current.
    pub fn opened(&mut self, id: &str, micros: u64, now: u64) {
        let sample = self.samples.entry(id.to_owned()).or_default();
        sample.average_micros = if sample.count == 0 || now.saturating_sub(sample.at) > STALE_SECS {
            sample.count = 0;
            micros
        } else {
            (sample.average_micros * 3 + micros) / 4
        };
        sample.count = sample.count.saturating_add(1);
        sample.at = now;
        if self.current.as_deref() != Some(id) {
            self.current = Some(id.to_owned());
            self.moved_at = now;
        }
    }

    /// Forget servers that left the fleet.
    pub fn retain(&mut self, ids: &[&str]) {
        self.samples.retain(|id, _| ids.contains(&id.as_str()));
        if self
            .current
            .as_deref()
            .is_some_and(|current| !ids.contains(&current))
        {
            self.current = None;
        }
    }

    fn fresh(&self, id: &str, now: u64) -> Option<&Sample> {
        self.samples
            .get(id)
            .filter(|sample| now.saturating_sub(sample.at) <= STALE_SECS)
    }

    /// The server to start the next cycle with, among `ids`.
    pub fn choose(&mut self, ids: &[&str], now: u64) -> Option<String> {
        let best = ids
            .iter()
            .filter_map(|id| Some((*id, self.fresh(id, now)?)))
            .filter(|(_, sample)| sample.count >= MIN_SAMPLES)
            .min_by_key(|(id, sample)| (sample.average_micros, *id))
            .map(|(id, sample)| (id.to_owned(), sample.average_micros));
        let Some(current) = self
            .current
            .clone()
            .filter(|current| ids.contains(&current.as_str()))
        else {
            return best.map(|(id, _)| id);
        };
        let (Some((candidate, fast)), Some(sample)) = (best, self.fresh(&current, now)) else {
            return Some(current);
        };
        let slow = sample.average_micros;
        let gain = slow.saturating_sub(fast);
        let moves = candidate != current
            && now.saturating_sub(self.moved_at) >= HOLD_SECS
            && gain >= MIN_GAIN_MICROS
            && gain * 100 >= slow * MIN_GAIN_PERCENT;
        if !moves {
            return Some(current);
        }
        self.current = Some(candidate.clone());
        self.moved_at = now;
        Some(candidate)
    }
}

#[cfg(test)]
#[path = "preference_tests.rs"]
mod tests;
