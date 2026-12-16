//! A user's flow never waits on exploration.
//!
//! x64-live-20 (12 Dec 2026): with the adaptive transport order, a family
//! that never carried (MasqueDerived over a network that drops QUIC) ranked
//! above the family that carried every flow, because UCB scores an untried
//! strategy at reward + 1.0. Each new flow then waited for that family's
//! connect deadline before falling back, about a minute in all after every
//! client restart.
//!
//! So whatever the reward estimate or the random exploration picks, a flow
//! starts on a family that carries (summed over every retained destination;
//! the Brain's state persists across restarts). The order is: the families
//! that carried and have not failed `DEMOTE_AFTER_FAILURES` times in a row
//! since, then those never tried, then those that carried before but now
//! fail in a row, then those that failed `DEFER_AFTER_TRIALS` times without
//! one success. A failing family comes back at its next success, which it
//! can only get as a fallback (review R1, 13 Dec 2026: a family that carried
//! once on home Wi-Fi must not lead on a network that drops it). With no
//! carrying family at all (a cold start) the configured order stands, failed
//! families last.
//!
//! The relay profile rotates the order once per drift epoch
//! (`rotate_transports_per_session`, 15 min by default) to vary the traffic
//! shape. Applied to the whole order that rotation put a dropped family first
//! for a whole epoch, so here it turns only the families that carry: with one
//! there is nothing to turn, with two or more the shape drifts between them.
//! The profile's own rotation is then off for the session, since it was
//! applied here.
//!
//! On a clean network the first configured family carries every flow, the
//! others are never tried, and the rotation would stay off for good (review
//! R2). So, while the rotation is on and some family carries, a family never
//! tried leads one flow per epoch at most, with a connect deadline of
//! `TRIAL_CONNECT_MS`, the carrying families right behind it. Each family
//! gets that once: it then carries (and the rotation has another family to
//! turn) or has a failure and is never led again. The price is one wait of
//! at most `TRIAL_CONNECT_MS` per untried family.
//!
//! When R1 has taken every carrying family off the lead, the families never
//! tried go first. Each of them gets the same `TRIAL_CONNECT_MS` deadline at
//! whatever place it holds, until it has a result (review r3, N3): the flow
//! then reaches the family that carried before within seconds instead of
//! after a full connect deadline per untried family. A cold start, with no
//! family that ever carried, keeps the full deadlines.
use crate::relay::family_trial;
#[cfg(test)]
pub(crate) use crate::relay::family_trial::TRIAL_CONNECT_MS;
use aegis_core::brain::StrategyRecord;
use aegis_core::{Brain, RelaySettings, TunnelTransportFamily};
use std::collections::HashMap;

/// Trials without one success after which a family goes last.
pub(crate) const DEFER_AFTER_TRIALS: u64 = 3;
/// Failures in a row after which a family that carried stops leading.
pub(crate) const DEMOTE_AFTER_FAILURES: u64 = 3;

fn record(
    records: &HashMap<String, StrategyRecord>,
    family: TunnelTransportFamily,
) -> StrategyRecord {
    records
        .get(crate::relay_transport_key(family))
        .copied()
        .unwrap_or_default()
}

fn carries(record: StrategyRecord) -> bool {
    record.successes > 0 && record.failure_streak < DEMOTE_AFTER_FAILURES
}

/// Order `order` in place: carrying families (turned by `rotation` when
/// given), then untried ones, then failing ones, then dead ones. `true` when
/// it changed.
pub(crate) fn reorder(
    order: &mut Vec<TunnelTransportFamily>,
    records: &HashMap<String, StrategyRecord>,
    rotation: Option<u64>,
) -> bool {
    let before = order.clone();
    let mut proven = Vec::new();
    let mut untried = Vec::new();
    let mut failing = Vec::new();
    let mut dead = Vec::new();
    for family in order.iter().copied() {
        let record = record(records, family);
        if carries(record) {
            proven.push(family);
        } else if record.successes > 0 {
            failing.push(family);
        } else if record.trials >= DEFER_AFTER_TRIALS {
            dead.push(family);
        } else {
            untried.push(family);
        }
    }
    if let Some(seed) = rotation.filter(|_| proven.len() > 1) {
        let offset = (seed % proven.len() as u64) as usize;
        proven.rotate_left(offset);
    }
    proven.extend(untried);
    proven.extend(failing);
    proven.extend(dead);
    *order = proven;
    *order != before
}

/// Families never tried that lead because every family that carried now
/// fails in a row (review r3, N3); empty while some family carries and on a
/// cold start.
pub(crate) fn unproven_lead(
    order: &[TunnelTransportFamily],
    records: &HashMap<String, StrategyRecord>,
) -> Vec<TunnelTransportFamily> {
    let rows: Vec<_> = order
        .iter()
        .map(|family| record(records, *family))
        .collect();
    if rows.iter().any(|row| carries(*row)) || !rows.iter().any(|row| row.successes > 0) {
        return Vec::new();
    }
    order
        .iter()
        .zip(rows)
        .filter(|(_, row)| row.trials == 0)
        .map(|(family, _)| *family)
        .collect()
}

/// The family never tried that may lead one flow of `epoch`, moved to the
/// front of `order` (already reordered); `None` when no trial is due.
pub(crate) fn lead_trial(
    brain: &Brain,
    order: &mut Vec<TunnelTransportFamily>,
    records: &HashMap<String, StrategyRecord>,
    epoch: u64,
) -> Option<TunnelTransportFamily> {
    if !order
        .first()
        .is_some_and(|first| carries(record(records, *first)))
    {
        return None;
    }
    let index = order
        .iter()
        .position(|family| record(records, *family).trials == 0)?;
    let family = order[index];
    if !brain.claim_lead_trial(epoch, crate::relay_transport_key(family)) {
        return None;
    }
    order.remove(index);
    order.insert(0, family);
    Some(family)
}

/// Apply [`reorder`] and [`lead_trial`] with the Brain's records of this
/// epoch, turning the carrying families by the profile's epoch rotation when
/// that is on.
pub(crate) async fn apply(brain: &Brain, settings: &mut RelaySettings) {
    let epoch = crate::relay::transport_rotation_seed(&settings.policy);
    let records = brain.strategy_records_for_epoch(epoch).await;
    let rotate = settings.policy.rotate_transports_per_session;
    let before = settings.transport_priority.clone();
    let changed = reorder(
        &mut settings.transport_priority,
        &records,
        rotate.then_some(epoch),
    );
    let trial = rotate
        .then(|| lead_trial(brain, &mut settings.transport_priority, &records, epoch))
        .flatten();
    if let Some(family) = trial {
        family_trial::pend(family);
    }
    family_trial::set_unproven_lead(unproven_lead(&settings.transport_priority, &records));
    if changed || trial.is_some() {
        tracing::debug!(
            ?before,
            after = ?settings.transport_priority,
            ?trial,
            "relay order: carrying families first"
        );
    }
    settings.policy.rotate_transports_per_session = false;
}

/// `settings` adjusted by [`apply`].
pub(crate) async fn settings(brain: &Brain, settings: &RelaySettings) -> RelaySettings {
    let mut adjusted = settings.clone();
    apply(brain, &mut adjusted).await;
    adjusted
}

#[cfg(test)]
#[path = "relay_order_proven_tests.rs"]
mod tests;
