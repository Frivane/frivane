//! How often each preferred strategy was tried, how often it carried, and how
//! many outcomes in a row it has failed, over every retained destination. A
//! relay transport family that carried is proven for the relays this client
//! uses until it fails several times in a row; one that never carried is not,
//! however the reward estimate ranks it.
use super::Brain;
use crate::signals::classify::FailSignal;
use std::collections::{HashMap, HashSet};

/// Trials, successes and current failure run of one strategy, summed over
/// retained keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrategyRecord {
    pub trials: u64,
    pub successes: u64,
    /// Outcomes since the strategy's last success that were not successes.
    pub failure_streak: u64,
}

/// Records of one epoch plus the outcomes recorded since (review R5, 13 Dec
/// 2026): a relay flow reads this small map instead of scanning up to 16 384
/// rows under the state lock. The scan runs once per epoch; every outcome
/// this Brain records afterwards is applied to the cached record at once, so
/// a failure run counts from the next flow. Outcomes written by another Brain
/// on the same state file show from the next epoch.
#[derive(Default)]
pub(super) struct RecordCache {
    epoch: Option<u64>,
    records: HashMap<String, StrategyRecord>,
    /// Epoch of the last leading trial, and the strategies ever led.
    trial_epoch: Option<u64>,
    trialled: HashSet<String>,
}

/// One strategy's latest success time and its rows that end in failures:
/// (update time, failure run).
type Runs = (u64, Vec<(u64, u64)>);

impl Brain {
    /// Records of the preferred strategies that have any retained trial.
    ///
    /// The failure run is read from each row's own run and update time: the
    /// rows updated after the strategy's latest success add their runs. A
    /// row's run may have started before that success, so the run can come
    /// out longer than it was; rows written before runs were kept count as
    /// ending in a success. [`Self::strategy_records_for_epoch`] uses this
    /// only for its first scan and then keeps the exact run.
    pub async fn strategy_records(&self) -> HashMap<String, StrategyRecord> {
        self.state
            .read(|snapshot| {
                let mut records: HashMap<String, StrategyRecord> = HashMap::new();
                let mut runs: HashMap<&str, Runs> = HashMap::new();
                for (entry, stats) in &snapshot.strategy_stats {
                    let Some((_, strategy)) = entry.rsplit_once('|') else {
                        continue;
                    };
                    if !self.preferred_order.iter().any(|name| name == strategy) {
                        continue;
                    }
                    let record = records.entry(strategy.to_string()).or_default();
                    record.trials = record.trials.saturating_add(stats.trials);
                    record.successes = record.successes.saturating_add(stats.successes);
                    let updated = stats.last_updated_unix_ms.unwrap_or(0);
                    let (latest_success, failing) = runs.entry(strategy).or_default();
                    if stats.consecutive_failures == 0 {
                        *latest_success = (*latest_success).max(updated);
                    } else {
                        failing.push((updated, stats.consecutive_failures));
                    }
                }
                for (strategy, (latest_success, failing)) in runs {
                    if let Some(record) = records.get_mut(strategy) {
                        record.failure_streak = failing
                            .iter()
                            .filter(|(updated, _)| *updated > latest_success)
                            .fold(0u64, |sum, (_, run)| sum.saturating_add(*run));
                    }
                }
                records
            })
            .await
    }

    /// [`Self::strategy_records`] scanned once per `epoch` and kept current
    /// with the outcomes this Brain records. A new epoch takes trials and
    /// successes from the new scan but keeps the failure runs this Brain
    /// counted outcome by outcome; only the first scan after a start reads
    /// them from the rows.
    pub async fn strategy_records_for_epoch(&self, epoch: u64) -> HashMap<String, StrategyRecord> {
        {
            let cache = self.record_cache.lock().unwrap_or_else(|p| p.into_inner());
            if cache.epoch == Some(epoch) {
                return cache.records.clone();
            }
        }
        let mut records = self.strategy_records().await;
        let mut cache = self.record_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.epoch.is_some() {
            for (strategy, record) in records.iter_mut() {
                if let Some(counted) = cache.records.get(strategy) {
                    record.failure_streak = counted.failure_streak;
                }
            }
        }
        cache.epoch = Some(epoch);
        cache.records = records.clone();
        records
    }

    /// Claim the one leading trial of `epoch` for `strategy` (relay order,
    /// review R2): granted when no strategy was led in this epoch and this
    /// strategy was never led by this Brain.
    pub fn claim_lead_trial(&self, epoch: u64, strategy: &str) -> bool {
        let mut cache = self.record_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.trial_epoch == Some(epoch) || cache.trialled.contains(strategy) {
            return false;
        }
        cache.trial_epoch = Some(epoch);
        cache.trialled.insert(strategy.to_string());
        true
    }

    /// Apply one recorded outcome to the cached records.
    pub(super) fn note_record(&self, strategy: &str, signal: &FailSignal) {
        if !self.preferred_order.iter().any(|name| name == strategy) {
            return;
        }
        let mut cache = self.record_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.epoch.is_none() {
            return;
        }
        let record = cache.records.entry(strategy.to_string()).or_default();
        record.trials = record.trials.saturating_add(1);
        if matches!(signal, FailSignal::Success) {
            record.successes = record.successes.saturating_add(1);
        }
        record.failure_streak = if signal.is_success() {
            0
        } else {
            record.failure_streak.saturating_add(1)
        };
    }
}

#[cfg(test)]
#[path = "proven_tests.rs"]
mod tests;
