//! Объяснение конечных решений без ключа сети и адресов носителей.
use super::{CarrierOutcome, CarrierPlan, CarrierSignal, CarrierTransition, NetworkState};
use aegis_explain::{emit, Decision, Metrics, Module, Reason};
use std::time::Instant;

pub(super) fn signal(signal: CarrierSignal) -> Reason {
    match signal {
        CarrierSignal::DialTimeout => Reason::DialTimeout,
        CarrierSignal::DialRefused => Reason::DialRefused,
        CarrierSignal::HandshakeReset => Reason::HandshakeReset,
        CarrierSignal::EstablishmentTimeout => Reason::EstablishmentTimeout,
        CarrierSignal::EdgeRefused => Reason::EdgeRefused,
        CarrierSignal::SessionFreeze => Reason::SessionFreeze,
        CarrierSignal::ThroughputCollapse => Reason::ThroughputCollapse,
        CarrierSignal::SessionReset => Reason::SessionReset,
    }
}

pub(super) fn planned(
    state: &NetworkState,
    plan: &CarrierPlan,
    remembered: Option<usize>,
    now: Instant,
) {
    let (decision, reason) = if plan.trial.is_some() {
        (Decision::Probe, Reason::CooldownExpired)
    } else if remembered.is_some() {
        (Decision::Selected, Reason::StartupMemory)
    } else if state.breakers.iter().any(|b| b.trial) {
        (Decision::Selected, Reason::ProbeInFlight)
    } else if state
        .breakers
        .iter()
        .any(|b| b.open_until.is_some_and(|until| now < until))
    {
        (Decision::Selected, Reason::CooldownActive)
    } else {
        (Decision::Selected, Reason::ProfileOrder)
    };
    emit(
        Module::Carrier,
        decision,
        reason,
        Metrics {
            index: plan.order.first().copied().unwrap_or(0),
            count: plan.order.len(),
            duration_ms: state
                .breakers
                .iter()
                .filter_map(|b| b.open_until)
                .filter(|until| *until > now)
                .map(|until| until.duration_since(now))
                .min()
                .unwrap_or_default()
                .as_millis() as u64,
            ..Metrics::default()
        },
    );
}

pub(super) fn recorded(
    transitions: &[CarrierTransition],
    outcome: CarrierOutcome,
    carrier: usize,
    degraded: u8,
    threshold: u8,
    started: Instant,
    now: Instant,
) {
    if let CarrierOutcome::Failed(failure) = outcome {
        if transitions.is_empty() {
            emit(
                Module::Carrier,
                Decision::Observed,
                signal(failure),
                Metrics {
                    index: carrier,
                    count: usize::from(degraded),
                    limit: usize::from(threshold),
                    duration_ms: now.saturating_duration_since(started).as_millis() as u64,
                    ..Metrics::default()
                },
            );
        }
    }
    for transition in transitions {
        let (decision, reason, index, duration_ms) = match transition {
            CarrierTransition::CooldownStarted {
                carrier,
                signal: failure,
                cooldown,
            } => (
                Decision::Cooldown,
                signal(*failure),
                *carrier,
                cooldown.as_millis() as u64,
            ),
            CarrierTransition::Recovered { carrier } => {
                (Decision::Recovered, Reason::Authenticated, *carrier, 0)
            }
            CarrierTransition::ActiveSwitched { to, .. } => {
                (Decision::Opened, Reason::Authenticated, *to, 0)
            }
        };
        emit(
            Module::Carrier,
            decision,
            reason,
            Metrics {
                index,
                limit: usize::from(threshold),
                duration_ms,
                ..Metrics::default()
            },
        );
    }
}
