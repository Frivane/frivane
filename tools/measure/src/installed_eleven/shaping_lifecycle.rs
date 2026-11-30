//! Structural local custody, not an installed-population attestation. The
//! independent manifest must bind every trial/peer/export and the frozen plan.
use aegis_core::{
    research_export::{Event, ExportRow, Outcome},
    shaping_lifecycle::{Direction, Role},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Serialize, Default)]
pub(super) struct Evidence {
    pub trials: usize,
    pub attempts: usize,
    pub failed_attempts: usize,
    pub aborted_attempts: usize,
    pub sessions: usize,
    pub failed_sessions: usize,
    pub aborted_sessions: usize,
    pub reservations: usize,
    pub refused_reservations: usize,
    pub unstarted_reservations: usize,
    pub directions: usize,
    pub failed_directions: usize,
    pub aborted_directions: usize,
    pub peer_sessions: Vec<PeerSession>,
    pub retry_links: Vec<RetryLink>,
    pub direction_links: Vec<DirectionLink>,
}
#[derive(serde::Serialize)]
pub(super) struct RetryLink {
    pub attempt: u64,
    pub trial: u64,
    pub retry: u32,
    pub outcome: Outcome,
}
#[derive(serde::Serialize)]
pub(super) struct DirectionLink {
    pub stream: u64,
    pub session: u64,
    pub attempt: u64,
    pub direction: Direction,
    pub reservation: Option<u64>,
    pub outcome: Outcome,
}
#[derive(serde::Serialize)]
pub(super) struct PeerSession {
    pub attempt: u64,
    pub role: Role,
    pub tag: [u8; 32],
}

fn terminal(rows: &[ExportRow]) -> Result<Outcome, &'static str> {
    match rows.last().map(|r| &r.event) {
        Some(Event::End { outcome, .. } | Event::LifecycleEnd { outcome }) => Ok(*outcome),
        Some(Event::Aborted) => Ok(Outcome::Aborted),
        _ => Err("shaping_lifecycle_missing_terminal"),
    }
}

#[cfg(test)]
mod tests;

/// Remove only checked metadata streams and checked Direction prefixes. Raw
/// legacy diagnostics remain available, but cannot supply lifecycle evidence.
pub(super) fn extract(
    streams: &mut BTreeMap<u64, Vec<ExportRow>>,
    profile: [u8; 32],
    net: Option<&aegis_core::traffic_privacy::netshaper::NetShaperConfig>,
) -> Result<Option<Evidence>, &'static str> {
    if !streams
        .values()
        .any(|r| matches!(r[0].event, Event::Trial { .. }))
    {
        if streams
            .values()
            .any(|r| !matches!(r[0].event, Event::Begin { .. }))
        {
            return Err("shaping_lifecycle_orphan_metadata");
        }
        return Ok(None);
    }
    let mut proof = Evidence::default();
    let mut trials = BTreeMap::new();
    let mut attempts = BTreeMap::new();
    let mut retries = BTreeMap::<u64, u32>::new();
    let mut sessions = BTreeMap::new();
    let mut worker_attempts = BTreeSet::new();
    let mut handshake = BTreeSet::new();
    let mut reservations = BTreeMap::new();
    let mut reservation_attempts = BTreeMap::new();
    let mut scopes = BTreeMap::<[u8; 32], (u32, u128, u128)>::new();
    for (&id, rows) in streams.iter() {
        let outcome = terminal(rows)?;
        if matches!(
            rows[0].event,
            Event::Trial { .. } | Event::Attempt { .. } | Event::Session { .. }
        ) && !matches!(
            rows.last().map(|r| &r.event),
            Some(Event::LifecycleEnd { .. } | Event::Aborted)
        ) {
            return Err("shaping_lifecycle_foreign_terminal");
        }
        match &rows[0].event {
            Event::Trial {
                profile: actual,
                role,
            } => {
                if actual != &profile || rows.len() != 2 {
                    return Err("shaping_lifecycle_profile_or_trial");
                }
                trials.insert(id, *role);
                proof.trials += 1;
            }
            Event::Attempt { trial, retry } => {
                if rows.len() != 2 || !trials.contains_key(trial) || *trial >= id {
                    return Err("shaping_lifecycle_trial_link");
                }
                let expected = retries.entry(*trial).or_default();
                if retry != expected {
                    return Err("shaping_lifecycle_retry_population");
                }
                *expected = expected
                    .checked_add(1)
                    .ok_or("shaping_lifecycle_retry_capacity")?;
                attempts.insert(id, (*trial, outcome));
                proof.retry_links.push(RetryLink {
                    attempt: id,
                    trial: *trial,
                    retry: *retry,
                    outcome,
                });
                proof.attempts += 1;
                proof.failed_attempts += usize::from(outcome == Outcome::Incomplete);
                proof.aborted_attempts += usize::from(outcome == Outcome::Aborted);
            }
            Event::Session { attempt } => {
                let Some((trial, _)) = attempts.get(attempt) else {
                    return Err("shaping_lifecycle_attempt_link");
                };
                if *attempt >= id {
                    return Err("shaping_lifecycle_attempt_link");
                }
                if let Some(Event::PeerSession { tag }) = rows.get(1).map(|r| &r.event) {
                    if rows.len() != 3
                        || outcome != Outcome::Complete
                        || !handshake.insert(*attempt)
                    {
                        return Err("shaping_lifecycle_peer_session");
                    }
                    proof.peer_sessions.push(PeerSession {
                        attempt: *attempt,
                        role: trials[trial],
                        tag: *tag,
                    });
                } else {
                    if rows.len() != 2 || !worker_attempts.insert(*attempt) {
                        return Err("shaping_lifecycle_duplicate_session");
                    }
                    sessions.insert(id, (*attempt, outcome));
                    proof.sessions += 1;
                    proof.failed_sessions += usize::from(outcome == Outcome::Incomplete);
                    proof.aborted_sessions += usize::from(outcome == Outcome::Aborted);
                }
            }
            Event::Reservation {
                attempt: Some(attempt),
                profile: actual,
            } => {
                let p = net.ok_or("shaping_lifecycle_foreign_budget")?;
                if actual != &profile
                    || !attempts.contains_key(attempt)
                    || *attempt >= id
                    || rows.len() != 3
                {
                    return Err("net_shaper_reservation_attempt_link");
                }
                let Event::Budget {
                    scope_id,
                    epochs,
                    directions,
                    slots,
                    reserved_releases,
                    charged_n,
                    charged_d,
                    admitted,
                } = &rows[1].event
                else {
                    return Err("net_shaper_missing_budget");
                };
                if *epochs != p.epoch_stream.as_ref().map_or(1, |e| e.epochs)
                    || *directions != 2
                    || *slots != p.slots
                    || outcome
                        != if *admitted {
                            Outcome::Complete
                        } else {
                            Outcome::Incomplete
                        }
                {
                    return Err("net_shaper_reservation_profile_or_outcome");
                }
                if !matches!(
                    rows[2].event,
                    Event::End {
                        source_eof: false,
                        pending: 0,
                        ..
                    }
                ) || (!admitted && attempts[attempt].1 == Outcome::Complete)
                {
                    return Err("net_shaper_reservation_terminal");
                }
                let old = scopes.entry(*scope_id).or_insert((0, 0, 1));
                let count = slots
                    .checked_mul(*epochs)
                    .and_then(|v| v.checked_mul(2))
                    .ok_or("net_shaper_reservation_overflow")?;
                let cost_n = u128::from(count)
                    .checked_mul((p.queue_cap as u128).pow(2))
                    .ok_or("net_shaper_reservation_overflow")?;
                let cost_d = 2 * u128::from(p.sigma_bytes).pow(2);
                let add =
                    |a: u128, b: u128| a.checked_mul(b).ok_or("net_shaper_reservation_overflow");
                let proposed_n = add(old.1, cost_d)?
                    .checked_add(add(cost_n, old.2)?)
                    .ok_or("net_shaper_reservation_overflow")?;
                let proposed_d = add(old.2, cost_d)?;
                if let Some(policy) = &p.privacy_budget {
                    let ln = super::raw_export::rational(&policy.rho_limit_n)?;
                    let ld = super::raw_export::rational(&policy.rho_limit_d)?;
                    if ld == 0 || *admitted != (add(proposed_n, ld)? <= add(ln, proposed_d)?) {
                        return Err("net_shaper_reservation_limit");
                    }
                }
                let (expected_n, expected_d) = if *admitted {
                    (proposed_n, proposed_d)
                } else {
                    (old.1, old.2)
                };
                let n = super::raw_export::rational(charged_n)?;
                let d = super::raw_export::rational(charged_d)?;
                let expected_releases = if *admitted {
                    old.0
                        .checked_add(count)
                        .ok_or("net_shaper_reservation_overflow")?
                } else {
                    old.0
                };
                if d == 0
                    || add(n, expected_d)? != add(expected_n, d)?
                    || *reserved_releases != expected_releases
                {
                    return Err("net_shaper_reservation_reset_refund_or_population");
                }
                // Keep the producer's reduced rational to bound intermediates.
                *old = (*reserved_releases, n, d);
                if reservation_attempts.insert(*attempt, *admitted).is_some() {
                    return Err("net_shaper_duplicate_reservation");
                }
                reservations.insert(id, (*attempt, *admitted));
                proof.reservations += 1;
                proof.refused_reservations += usize::from(!admitted);
            }
            Event::Direction { .. } => {}
            _ => return Err("shaping_lifecycle_unlinked_population"),
        }
    }
    let mut used = BTreeSet::new();
    let mut directions = BTreeMap::<u64, BTreeSet<Direction>>::new();
    let mut senders = BTreeMap::new();
    for (&id, rows) in streams.iter() {
        let Event::Direction {
            session,
            direction,
            reservation,
        } = &rows[0].event
        else {
            continue;
        };
        let Some((attempt, session_outcome)) = sessions.get(session) else {
            return Err("shaping_lifecycle_session_link");
        };
        if *session >= id
            || !handshake.contains(attempt)
            || !directions.entry(*session).or_default().insert(*direction)
        {
            return Err("shaping_lifecycle_direction_link");
        }
        if net.is_some() {
            let Some(reservation) = reservation else {
                return Err("net_shaper_missing_reservation_link");
            };
            if reservations.get(reservation) != Some(&(*attempt, true)) || *reservation >= *session
            {
                return Err("net_shaper_reservation_session_retry_link");
            }
            used.insert(*reservation);
        } else if reservation.is_some() {
            return Err("shaping_lifecycle_foreign_reservation");
        }
        let outcome = terminal(rows)?;
        proof.direction_links.push(DirectionLink {
            stream: id,
            session: *session,
            attempt: *attempt,
            direction: *direction,
            reservation: *reservation,
            outcome,
        });
        if *session_outcome == Outcome::Complete && outcome != Outcome::Complete {
            return Err("shaping_lifecycle_false_session_success");
        }
        proof.directions += 1;
        proof.failed_directions += usize::from(outcome == Outcome::Incomplete);
        proof.aborted_directions += usize::from(outcome == Outcome::Aborted);
        if *direction == Direction::Send {
            // Admission can fail after links were created but before Begin.
            if rows.len() == 2 && outcome == Outcome::Aborted {
                continue;
            }
            senders.insert(id, rows[1..].to_vec());
        } else if rows.len() != 2
            || !matches!(rows[1].event, Event::LifecycleEnd { .. } | Event::Aborted)
        {
            return Err("shaping_lifecycle_receiver_events");
        }
    }
    for (session, (attempt, _)) in &sessions {
        if directions.get(session).map(BTreeSet::len) != Some(2) || !handshake.contains(attempt) {
            return Err("shaping_lifecycle_incomplete_direction_population");
        }
    }
    for (attempt, (_, outcome)) in &attempts {
        if net.is_some()
            && handshake.contains(attempt)
            && reservation_attempts.get(attempt) != Some(&true)
        {
            return Err("net_shaper_unreserved_peer_session");
        }
        if *outcome == Outcome::Complete
            && (!handshake.contains(attempt) || !worker_attempts.contains(attempt))
        {
            return Err("shaping_lifecycle_success_without_peer_session");
        }
    }
    proof.unstarted_reservations = reservations
        .iter()
        .filter(|(id, (_, admitted))| *admitted && !used.contains(id))
        .count();
    *streams = senders;
    Ok(Some(proof))
}
