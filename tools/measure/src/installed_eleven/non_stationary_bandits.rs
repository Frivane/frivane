//! Independent finite-history SW/D-UCB replay of actual learner records.
use super::{close, decode, MIN_SAMPLES};
use aegis_core::{
    brain::recent_routes::paper_bandit::PaperAlgorithm,
    routing_export::{DialStage, EstablishmentBoundary, Record, RoutingEvent},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

struct Context {
    pool: Vec<usize>,
    history: Vec<(usize, u8)>,
    ranked: Vec<usize>,
    attempts: BTreeMap<u64, usize>,
    admission_rounds: BTreeMap<u64, u64>,
    settled: BTreeSet<u64>,
    dials: BTreeMap<u64, (u64, u64, bool)>,
    authenticated: BTreeSet<u64>,
    opened: BTreeSet<u64>,
}

/// Typed *local* evidence for the coordinator's acceptance core. This cannot
/// establish installed/listener custody, population completeness across process
/// restarts, churn or preregistered precision. Never convert it directly to PASS.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProcessEvidence {
    pub contexts: usize,
    pub ranks: usize,
    pub attempts: usize,
    pub rewarded: usize,
    pub cancelled: usize,
    pub abandoned: usize,
    pub dials: usize,
    pub authenticated: usize,
    pub opened: usize,
}

pub(super) fn check(client: &Value, records: &[&Record]) -> Result<(), &'static str> {
    let evidence = check_process(client, records)?;
    debug_assert_eq!(
        evidence.attempts,
        evidence.rewarded + evidence.cancelled + evidence.abandoned
    );
    debug_assert!(evidence.contexts > 0 && evidence.ranks > 0);
    debug_assert!(
        evidence.opened <= evidence.authenticated && evidence.authenticated <= evidence.attempts
    );
    // Dials may outnumber tickets (e.g. a refused outer ECH retry); they are
    // process facts, not independent listener observations or replay permission.
    debug_assert!(evidence.dials <= records.len());
    Ok(())
}

pub(super) fn check_process(
    client: &Value,
    records: &[&Record],
) -> Result<ProcessEvidence, &'static str> {
    let algorithm: PaperAlgorithm = decode(
        client
            .pointer("/relay/endpoint_bandit/algorithm")
            .ok_or("missing_installed_consumer")?,
    )?;
    algorithm.validate().map_err(|_| "bandit_settings")?;
    let pool_len = client
        .pointer("/relay/endpoints")
        .and_then(Value::as_array)
        .ok_or("bandit_pool")?
        .len();
    let mut contexts = BTreeMap::<u64, Context>::new();
    let mut outcomes = 0;
    let mut ranks = 0;
    let mut attempts = BTreeSet::new();
    let mut dials = BTreeSet::new();
    let mut cancelled = 0;
    let mut abandoned = 0;
    for record in records {
        if let RoutingEvent::Context {
            algorithm: observed,
            pool,
            starting_round,
        } = &record.observation
        {
            if observed != &algorithm
                || *starting_round != 0
                || pool.is_empty()
                || pool.len() > pool_len
                || pool.iter().any(|id| *id >= pool_len)
                || pool.iter().collect::<BTreeSet<_>>().len() != pool.len()
                || contexts.contains_key(&record.context)
            {
                return Err("bandit_context_or_history_gap");
            }
            contexts.insert(
                record.context,
                Context {
                    pool: pool.clone(),
                    history: vec![],
                    ranked: vec![],
                    attempts: BTreeMap::new(),
                    admission_rounds: BTreeMap::new(),
                    settled: BTreeSet::new(),
                    dials: BTreeMap::new(),
                    authenticated: BTreeSet::new(),
                    opened: BTreeSet::new(),
                },
            );
            continue;
        }
        let context = contexts
            .get_mut(&record.context)
            .ok_or("bandit_missing_context")?;
        match &record.observation {
            RoutingEvent::Rank {
                round,
                eligible,
                cooldown,
                dependency_admitted,
                ranked,
                estimates,
            } => {
                ranks += 1;
                if ranks > 4096 {
                    return Err("insufficient_or_excessive_sample");
                }
                if *round != context.history.len() as u64
                    || eligible.iter().any(|id| !context.pool.contains(id))
                    || eligible.iter().collect::<BTreeSet<_>>().len() != eligible.len()
                    || ranked.iter().collect::<BTreeSet<_>>().len() != ranked.len()
                    || ranked.iter().any(|id| !eligible.contains(id))
                    || estimates.len() != ranked.len()
                {
                    return Err("bandit_rank_eligibility_or_round");
                }
                let expected_set: BTreeSet<_> = eligible
                    .iter()
                    .filter(|id| {
                        !cooldown.contains(id)
                            && dependency_admitted
                                .as_ref()
                                .is_none_or(|admitted| admitted.contains(id))
                    })
                    .copied()
                    .collect();
                if cooldown.iter().any(|id| !eligible.contains(id))
                    || ranked.iter().copied().collect::<BTreeSet<_>>() != expected_set
                {
                    return Err("bandit_rank_exclusion_gap");
                }
                let mut expected = Vec::new();
                for (id, estimate) in ranked.iter().zip(estimates) {
                    let (count, mean, bonus) =
                        estimate_reference(&algorithm, &context.history, *id);
                    if estimate.endpoint != *id
                        || !close(estimate.effective_trials, count)
                        || !close(estimate.mean, mean)
                        || !close(estimate.bonus, bonus)
                    {
                        return Err("bandit_estimator_equation");
                    }
                    expected.push((*id, count == 0.0, mean + bonus));
                }
                // Start from input order to independently check stable tie breaking.
                expected
                    .sort_by_key(|entry| eligible.iter().position(|id| *id == entry.0).unwrap());
                expected.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.total_cmp(&a.2)));
                if expected.iter().map(|entry| entry.0).collect::<Vec<_>>() != *ranked {
                    return Err("bandit_rank_order");
                }
                context.ranked = ranked.clone();
            }
            RoutingEvent::Attempt { endpoint, attempt } => {
                if !context.ranked.contains(endpoint)
                    || !attempts.insert(*attempt)
                    || context.attempts.insert(*attempt, *endpoint).is_some()
                {
                    return Err("bandit_ineligible_or_duplicate_attempt");
                }
                context
                    .admission_rounds
                    .insert(*attempt, context.history.len() as u64);
            }
            RoutingEvent::Dial {
                endpoint,
                attempt,
                dial,
                stage,
                remaining_ns,
            } => {
                if context.attempts.get(attempt) != Some(endpoint)
                    || context.settled.contains(attempt)
                    || context.authenticated.contains(attempt)
                {
                    return Err("bandit_foreign_or_post_auth_dial");
                }
                match stage {
                    DialStage::Started => {
                        if *remaining_ns == 0 || !dials.insert(*dial) {
                            return Err("bandit_duplicate_or_expired_dial");
                        }
                        context
                            .dials
                            .insert(*dial, (*attempt, *remaining_ns, false));
                    }
                    DialStage::Connected | DialStage::Failed | DialStage::Cancelled => {
                        let (owner, allowance, terminal) = context
                            .dials
                            .get_mut(dial)
                            .ok_or("bandit_missing_dial_start")?;
                        if *owner != *attempt || *terminal || *remaining_ns > *allowance {
                            return Err("bandit_dial_terminal_or_deadline");
                        }
                        *terminal = true;
                    }
                }
            }
            RoutingEvent::Establishment {
                endpoint,
                attempt,
                boundary,
                remaining_ns,
            } => {
                if context.attempts.get(attempt) != Some(endpoint)
                    || context.settled.contains(attempt)
                    || *remaining_ns == 0
                {
                    return Err("bandit_foreign_or_expired_establishment");
                }
                match boundary {
                    EstablishmentBoundary::InnerAuthenticated => {
                        if !context.authenticated.insert(*attempt) {
                            return Err("bandit_authentication_replay");
                        }
                    }
                    EstablishmentBoundary::OpenAccepted => {
                        if !context.authenticated.contains(attempt)
                            || !context.opened.insert(*attempt)
                        {
                            return Err("bandit_open_without_auth_or_replay");
                        }
                    }
                }
            }
            RoutingEvent::Outcome {
                endpoint,
                attempt,
                round,
                outbound,
                inbound,
                reward,
                evidence,
            } => {
                if context.attempts.get(attempt) != Some(endpoint)
                    || !context.settled.insert(*attempt)
                {
                    return Err("bandit_duplicate_or_foreign_outcome");
                }
                let valid = match (*evidence, reward) {
                    (2, Some(0)) | (4, Some(0)) | (8, None) => true,
                    (1, Some(1)) => *outbound && *inbound,
                    _ => false,
                };
                if !valid {
                    return Err("bandit_unqualified_outcome");
                }
                if let Some(reward) = reward {
                    if outcomes >= 4096 {
                        return Err("insufficient_or_excessive_sample");
                    }
                    context.history.push((*endpoint, *reward));
                    outcomes += 1;
                } else {
                    cancelled += 1;
                }
                if *round != context.history.len() as u64 {
                    return Err("bandit_global_round");
                }
            }
            RoutingEvent::Evidence {
                endpoint,
                attempt,
                evidence,
            } => {
                if context.attempts.get(attempt) != Some(endpoint)
                    || ![1, 2, 4, 8].contains(evidence)
                {
                    return Err("bandit_foreign_late_evidence");
                }
            }
            RoutingEvent::Abandoned {
                endpoint,
                attempt,
                round,
                ..
            } => {
                abandoned += 1;
                if context.attempts.get(attempt) != Some(endpoint)
                    || !context.settled.insert(*attempt)
                {
                    return Err("bandit_duplicate_or_foreign_abandonment");
                }
                // Drop records the ticket's immutable admission round. Other
                // attempts may have observed rewards while this one was alive.
                if context.admission_rounds.get(attempt) != Some(round) {
                    return Err("bandit_global_round");
                }
            }
            _ => return Err("foreign_routing_work"),
        }
    }
    if !(MIN_SAMPLES..=4096).contains(&outcomes) {
        return Err("insufficient_or_excessive_sample");
    }
    if contexts
        .values()
        .any(|context| context.attempts.len() != context.settled.len())
    {
        return Err("bandit_missing_outcome_or_cancellation");
    }
    if contexts
        .values()
        .any(|context| context.dials.values().any(|(_, _, terminal)| !terminal))
    {
        return Err("bandit_missing_dial_terminal");
    }
    // This verifies inner equations only. The caller still refuses installed
    // PASS: independent listener, churn, deadline and no-replay custody missing.
    Ok(ProcessEvidence {
        contexts: contexts.len(),
        ranks,
        attempts: attempts.len(),
        rewarded: outcomes,
        cancelled,
        abandoned,
        dials: dials.len(),
        authenticated: contexts
            .values()
            .map(|context| context.authenticated.len())
            .sum(),
        opened: contexts.values().map(|context| context.opened.len()).sum(),
    })
}

fn estimate_reference(
    algorithm: &PaperAlgorithm,
    history: &[(usize, u8)],
    arm: usize,
) -> (f64, f64, f64) {
    let mut count = 0.0;
    let mut sum = 0.0;
    let mut horizon: f64 = 0.0;
    for (age, &(id, reward)) in history.iter().rev().enumerate() {
        let weight = match algorithm {
            PaperAlgorithm::SlidingWindow { rounds, .. } => {
                if age < *rounds {
                    1.0
                } else {
                    0.0
                }
            }
            PaperAlgorithm::Discounted { gamma, .. } => gamma.powi(age as i32),
        };
        horizon += weight;
        if id == arm {
            count += weight;
            sum += weight * f64::from(reward);
        }
    }
    if count == 0.0 {
        return (0.0, 0.0, 0.0);
    }
    let (scale, xi) = match algorithm {
        PaperAlgorithm::SlidingWindow { xi, .. } => (1.0, xi),
        PaperAlgorithm::Discounted { xi, .. } => (2.0, xi),
    };
    let bonus = scale * (xi * horizon.max(1.0).ln() / count).sqrt();
    if !bonus.is_finite() {
        return (0.0, 0.0, 0.0);
    }
    (count, (sum / count).clamp(0.0, 1.0), bonus)
}
