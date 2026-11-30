//! Work-specific independent listener/churn correspondence. The registration
//! must come from the common trusted custody core, NEVER from this artifact.
//! Hash equality is not attestation. This API grants no installed PASS.
use super::{digest, hash_valid, non_stationary_bandits, routing};
use aegis_core::routing_export::{DialStage, EstablishmentBoundary, RoutingEvent, Work};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Independently pinned by the common custody owner, not deserialized from the
/// observer's document. Clock calibration is supplied by that owner as well.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub run_sha256: String,
    pub client_binary_sha256: String,
    pub observer_binary_sha256: String,
    pub process_export_sha256: String,
    pub listener_export_sha256: String,
    pub clock_id_sha256: String,
    pub process_origin_ns: u64,
    pub clock_error_ns: u64,
    pub capture_start_ns: u64,
    pub capture_end_ns: u64,
    pub trials: usize,
    pub attempts: usize,
    pub pins: Vec<ListenerPin>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerPin {
    pub endpoint: usize,
    pub generation: u64,
    pub identity_sha256: String,
    pub contexts: Vec<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerExport {
    pub version: u8,
    pub run_sha256: String,
    pub observer_binary_sha256: String,
    pub process_export_sha256: String,
    pub clock_id_sha256: String,
    pub capture_start_ns: u64,
    pub capture_end_ns: u64,
    pub states: Vec<ListenerState>,
    pub attempts: Vec<ObservedAttempt>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerState {
    pub at_ns: u64,
    pub endpoint: usize,
    pub generation: u64,
    pub identity_sha256: String,
    pub available: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Terminal {
    Progress,
    PreAuthOutage,
    Failure,
    Cancelled,
    Abandoned,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedAttempt {
    pub trial: usize,
    pub context: u64,
    pub attempt: u64,
    pub endpoint: usize,
    pub generation: u64,
    pub started_ns: u64,
    pub settled_ns: u64,
    pub deadline_ns: u64,
    pub authenticated_ns: Option<u64>,
    pub opened_ns: Option<u64>,
    /// Peer-observed positive application byte counts, not ACK or TLS bytes.
    pub outbound_bytes: u64,
    pub inbound_bytes: u64,
    pub terminal: Terminal,
    pub sockets: Vec<ObservedSocket>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedSocket {
    pub dial: u64,
    pub started_ns: u64,
    pub terminal_ns: u64,
    pub stage: DialStage,
    pub accepted_ns: Option<u64>,
}

/// Only correspondence within an externally sealed population. No precision,
/// provenance, installed acceptance or physical Internet claim is made here.
#[derive(Debug, PartialEq, Eq)]
pub struct ListenerEvidence {
    pub trials: usize,
    pub attempts: usize,
    pub sockets: usize,
    pub listener_restarts: usize,
    pub identity_changes: usize,
}

pub fn verify(
    client: &Value,
    process_bytes: &[u8],
    listener_bytes: &[u8],
    registration: &Registration,
) -> Result<ListenerEvidence, &'static str> {
    let config: aegis_core::routing_export::ExportConfig = super::decode(
        client
            .pointer("/research/routing")
            .ok_or("routing_export_disabled")?,
    )?;
    config
        .validate()
        .map_err(|_| "routing_export_config_binding")?;
    if !config.works.contains(&Work::NonStationaryBandits)
        || process_bytes.len() as u64 > config.max_bytes
    {
        return Err("routing_export_config_binding");
    }
    let r = registration;
    if [
        &r.run_sha256,
        &r.client_binary_sha256,
        &r.observer_binary_sha256,
        &r.process_export_sha256,
        &r.listener_export_sha256,
        &r.clock_id_sha256,
    ]
    .iter()
    .any(|h| !hash_valid(h))
        || r.client_binary_sha256 == r.observer_binary_sha256
        || r.capture_start_ns >= r.capture_end_ns
        || r.clock_error_ns >= r.capture_end_ns - r.capture_start_ns
        || r.trials == 0
        || r.trials > 4096
        || r.attempts == 0
        || r.attempts > 4096
        || r.pins.is_empty()
        || r.pins.len() > 4096
    {
        return Err("bandit_listener_registration");
    }
    if digest(process_bytes) != r.process_export_sha256
        || digest(listener_bytes) != r.listener_export_sha256
    {
        return Err("bandit_listener_hash_binding");
    }
    if listener_bytes.len() > super::MAX_JSON as usize {
        return Err("bandit_listener_size");
    }
    let observer: ListenerExport =
        super::strict_json::from_slice(listener_bytes).map_err(|_| "bandit_listener_schema")?;
    if observer.version != 1
        || observer.run_sha256 != r.run_sha256
        || observer.observer_binary_sha256 != r.observer_binary_sha256
        || observer.process_export_sha256 != r.process_export_sha256
        || observer.clock_id_sha256 != r.clock_id_sha256
        || observer.capture_start_ns != r.capture_start_ns
        || observer.capture_end_ns != r.capture_end_ns
    {
        return Err("bandit_listener_foreign_run_or_clock");
    }
    let records = routing::parse(
        process_bytes,
        &[
            Work::NonStationaryBandits,
            Work::ErrorAndAttackTolerance,
            Work::CatastrophicCascade,
        ],
    )?;
    let records: Vec<_> = records
        .iter()
        .filter(|row| row.work == Work::NonStationaryBandits)
        .collect();
    let process = non_stationary_bandits::check_process(client, &records)?;
    if process.attempts != r.attempts || observer.attempts.len() != r.attempts {
        return Err("bandit_listener_incomplete_population");
    }
    let mut pins = BTreeMap::new();
    for pin in &r.pins {
        if !hash_valid(&pin.identity_sha256)
            || pin.contexts.is_empty()
            || pin.contexts.len() > 4096
            || pin.contexts.iter().collect::<BTreeSet<_>>().len() != pin.contexts.len()
            || pins.insert((pin.endpoint, pin.generation), pin).is_some()
        {
            return Err("bandit_listener_pin");
        }
    }
    let mut states = BTreeMap::<usize, Vec<&ListenerState>>::new();
    let mut seen_pins = BTreeSet::new();
    let mut last_ns = r.capture_start_ns;
    let mut restarts = 0;
    let mut identity_changes = 0;
    if observer.states.len() > super::MAX_SAMPLES {
        return Err("bandit_listener_size");
    }
    for state in &observer.states {
        if state.at_ns < last_ns || state.at_ns > r.capture_end_ns {
            return Err("bandit_listener_churn_clock");
        }
        last_ns = state.at_ns;
        let pin = pins
            .get(&(state.endpoint, state.generation))
            .ok_or("bandit_listener_foreign_generation")?;
        seen_pins.insert((state.endpoint, state.generation));
        if state.identity_sha256 != pin.identity_sha256 {
            return Err("bandit_listener_identity");
        }
        let history = states.entry(state.endpoint).or_default();
        if let Some(previous) = history.last() {
            if state.at_ns <= previous.at_ns || state.available == previous.available {
                return Err("bandit_listener_churn_order");
            }
            if state.available {
                if previous.generation.checked_add(1) != Some(state.generation) {
                    return Err("bandit_listener_churn_generation");
                }
                restarts += 1;
                if previous.identity_sha256 != state.identity_sha256 {
                    let old = pins[&(previous.endpoint, previous.generation)];
                    if old.contexts.iter().any(|c| pin.contexts.contains(c)) {
                        return Err("bandit_listener_stale_identity_context");
                    }
                    identity_changes += 1;
                }
            } else if state.generation != previous.generation
                || state.identity_sha256 != previous.identity_sha256
            {
                return Err("bandit_listener_churn_generation");
            }
        } else if !state.available || state.generation != 0 || state.at_ns != r.capture_start_ns {
            return Err("bandit_listener_missing_initial_state");
        }
        history.push(state);
    }
    if restarts == 0 {
        return Err("bandit_listener_churn_missing");
    }
    if seen_pins.len() != pins.len()
        || states
            .values()
            .any(|history| history.last().unwrap().available)
    {
        return Err("bandit_listener_missing_state_or_teardown");
    }
    for row in &records {
        if let RoutingEvent::Context { pool, .. } = &row.observation {
            if pool.iter().any(|endpoint| {
                !pins
                    .values()
                    .any(|pin| pin.endpoint == *endpoint && pin.contexts.contains(&row.context))
            }) {
                return Err("bandit_listener_pool_identity_binding");
            }
        }
    }
    let mut attempts = BTreeMap::new();
    let mut trials = BTreeSet::new();
    let mut sockets = BTreeSet::new();
    for a in &observer.attempts {
        if a.trial >= r.trials
            || attempts.insert((a.context, a.attempt), a).is_some()
            || a.started_ns < r.capture_start_ns
            || a.started_ns > a.settled_ns
            || a.settled_ns > r.capture_end_ns
            || a.started_ns >= a.deadline_ns
            || a.deadline_ns > r.capture_end_ns
        {
            return Err("bandit_listener_attempt_population_or_clock");
        }
        trials.insert(a.trial);
        let pin = pins
            .get(&(a.endpoint, a.generation))
            .ok_or("bandit_listener_foreign_generation")?;
        if !pin.contexts.contains(&a.context) {
            return Err("bandit_listener_identity_context");
        }
        if a.sockets.len() > 4096 {
            return Err("bandit_listener_size");
        }
        for socket in &a.sockets {
            if !sockets.insert(socket.dial)
                || socket.started_ns < a.started_ns
                || socket.started_ns > socket.terminal_ns
                || socket.terminal_ns > a.settled_ns
                || socket.started_ns >= a.deadline_ns
                || a.authenticated_ns
                    .is_some_and(|auth| socket.started_ns >= auth)
            {
                return Err("bandit_listener_socket_replay_or_clock");
            }
            match (socket.stage, socket.accepted_ns) {
                (DialStage::Connected, Some(accepted))
                    if accepted >= socket.started_ns
                        && accepted <= a.deadline_ns
                        && socket.terminal_ns < a.deadline_ns =>
                {
                    let state = states
                        .get(&a.endpoint)
                        .and_then(|history| history.iter().rev().find(|s| s.at_ns <= accepted))
                        .ok_or("bandit_listener_missing_state")?;
                    if !state.available || state.generation != a.generation {
                        return Err("bandit_listener_accept_during_outage");
                    }
                }
                (DialStage::Failed | DialStage::Cancelled, None) => (),
                _ => return Err("bandit_listener_accept_or_terminal"),
            }
        }
        if let Some(auth) = a.authenticated_ns {
            if auth < a.started_ns
                || auth >= a.deadline_ns
                || auth > a.settled_ns
                || !a
                    .sockets
                    .iter()
                    .any(|s| s.stage == DialStage::Connected && s.terminal_ns <= auth)
            {
                return Err("bandit_listener_authentication_clock");
            }
        }
        if let Some(open) = a.opened_ns {
            if a.authenticated_ns.is_none_or(|auth| auth > open)
                || open >= a.deadline_ns
                || open > a.settled_ns
            {
                return Err("bandit_listener_open_without_auth_or_deadline");
            }
        }
        if a.terminal == Terminal::Progress
            && (a.outbound_bytes == 0 || a.inbound_bytes == 0 || a.opened_ns.is_none())
        {
            return Err("bandit_listener_ack_is_not_reward");
        }
        if a.terminal == Terminal::PreAuthOutage
            && (a.authenticated_ns.is_some()
                || a.opened_ns.is_some()
                || a.sockets.is_empty()
                || a.sockets.iter().any(|s| s.stage == DialStage::Connected))
        {
            return Err("bandit_listener_not_pre_auth_outage");
        }
    }
    if trials.len() != r.trials || sockets.len() != process.dials {
        return Err("bandit_listener_incomplete_population");
    }
    // No later attempt on any endpoint in a trial after inner authentication.
    for a in &observer.attempts {
        if let Some(auth) = a.authenticated_ns {
            if observer.attempts.iter().any(|next| {
                next.trial == a.trial && next.attempt != a.attempt && next.started_ns >= auth
            }) {
                return Err("bandit_listener_authenticated_replay");
            }
        }
    }
    let cooldown_ns = client
        .pointer("/relay/endpoint_bandit/pre_auth_block_ms")
        .and_then(Value::as_u64)
        .and_then(|ms| ms.checked_mul(1_000_000))
        .ok_or("bandit_listener_cooldown_config")?;
    let mut cooldown = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut dial_stages = BTreeSet::new();
    for row in records {
        let time = row
            .monotonic_ns
            .checked_add(r.process_origin_ns)
            .ok_or("bandit_listener_clock_overflow")?;
        if time < r.capture_start_ns || time > r.capture_end_ns {
            return Err("bandit_listener_process_outside_capture");
        }
        match &row.observation {
            RoutingEvent::Rank {
                eligible,
                cooldown: observed,
                ..
            } => {
                if eligible.iter().any(|endpoint| {
                    cooldown
                        .get(&(row.context, *endpoint))
                        .is_some_and(|until| {
                            r.clock_error_ns > 0 && near(time, *until, r.clock_error_ns)
                        })
                }) {
                    return Err("bandit_listener_cooldown_clock_ambiguous");
                }
                let expected: BTreeSet<_> = eligible
                    .iter()
                    .filter(|endpoint| {
                        cooldown
                            .get(&(row.context, **endpoint))
                            .is_some_and(|until| time < *until)
                    })
                    .copied()
                    .collect();
                if observed.iter().copied().collect::<BTreeSet<_>>() != expected {
                    return Err("bandit_listener_rank_cooldown");
                }
            }
            RoutingEvent::Attempt { endpoint, attempt } => {
                let a = attempts
                    .get(&(row.context, *attempt))
                    .ok_or("bandit_listener_missing_attempt")?;
                if *endpoint != a.endpoint
                    || !near(time, a.started_ns, r.clock_error_ns)
                    || cooldown
                        .get(&(row.context, *endpoint))
                        .is_some_and(|until| a.started_ns.saturating_sub(r.clock_error_ns) < *until)
                {
                    return Err("bandit_listener_decision_or_cooldown");
                }
                seen.insert((row.context, *attempt));
            }
            RoutingEvent::Dial {
                endpoint,
                attempt,
                dial,
                stage,
                remaining_ns,
            } => {
                let a = attempts
                    .get(&(row.context, *attempt))
                    .ok_or("bandit_listener_missing_attempt")?;
                let socket = a
                    .sockets
                    .iter()
                    .find(|s| s.dial == *dial)
                    .ok_or("bandit_listener_missing_socket")?;
                let observed = if *stage == DialStage::Started {
                    socket.started_ns
                } else {
                    socket.terminal_ns
                };
                if *endpoint != a.endpoint
                    || (*stage != DialStage::Started && *stage != socket.stage)
                    || !dial_stages.insert((*dial, *stage as u8))
                    || !near(time, observed, r.clock_error_ns)
                    || !near(
                        *remaining_ns,
                        a.deadline_ns.saturating_sub(time),
                        r.clock_error_ns,
                    )
                {
                    return Err("bandit_listener_dial_or_deadline");
                }
            }
            RoutingEvent::Establishment {
                attempt,
                boundary,
                remaining_ns,
                ..
            } => {
                let a = attempts[&(row.context, *attempt)];
                let observed = match boundary {
                    EstablishmentBoundary::InnerAuthenticated => a.authenticated_ns,
                    EstablishmentBoundary::OpenAccepted => a.opened_ns,
                }
                .ok_or("bandit_listener_missing_establishment")?;
                if !near(time, observed, r.clock_error_ns)
                    || !near(
                        *remaining_ns,
                        a.deadline_ns.saturating_sub(time),
                        r.clock_error_ns,
                    )
                {
                    return Err("bandit_listener_establishment_or_deadline");
                }
            }
            RoutingEvent::Outcome {
                endpoint,
                attempt,
                evidence,
                ..
            } => {
                let a = attempts[&(row.context, *attempt)];
                let expected = match evidence {
                    1 => Terminal::Progress,
                    2 => Terminal::PreAuthOutage,
                    4 => Terminal::Failure,
                    8 => Terminal::Cancelled,
                    _ => return Err("bandit_listener_outcome"),
                };
                if a.terminal != expected || !near(time, a.settled_ns, r.clock_error_ns) {
                    return Err("bandit_listener_outcome");
                }
                if expected == Terminal::PreAuthOutage {
                    cooldown.insert(
                        (row.context, *endpoint),
                        a.settled_ns
                            .checked_add(cooldown_ns)
                            .ok_or("bandit_listener_clock_overflow")?,
                    );
                }
            }
            RoutingEvent::Abandoned { attempt, .. } => {
                let a = attempts[&(row.context, *attempt)];
                if a.terminal != Terminal::Abandoned || !near(time, a.settled_ns, r.clock_error_ns)
                {
                    return Err("bandit_listener_outcome");
                }
            }
            _ => (),
        }
    }
    if seen.len() != attempts.len()
        || dial_stages.len() != sockets.len() * 2
        || process.authenticated
            != observer
                .attempts
                .iter()
                .filter(|a| a.authenticated_ns.is_some())
                .count()
        || process.opened
            != observer
                .attempts
                .iter()
                .filter(|a| a.opened_ns.is_some())
                .count()
    {
        return Err("bandit_listener_incomplete_population");
    }
    Ok(ListenerEvidence {
        trials: trials.len(),
        attempts: attempts.len(),
        sockets: sockets.len(),
        listener_restarts: restarts,
        identity_changes,
    })
}

fn near(a: u64, b: u64, error: u64) -> bool {
    a.abs_diff(b) <= error
}

#[cfg(test)]
#[path = "bandit_listener_custody_tests.rs"]
mod tests;
