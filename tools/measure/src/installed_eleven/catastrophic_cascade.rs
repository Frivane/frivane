//! Process-stage consistency is NOT independent observed correlated failure.
use aegis_core::{
    research_topology::LiveDependencyPolicy,
    routing_export::{Phase, Record, RoutingEvent},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

// Staged integration API: the common acceptance core must supply independently
// pinned trust/plan inputs. Never derive that trust from the submitted journal.
#[allow(dead_code)]
#[path = "topology_observer.rs"]
pub(crate) mod observer;

pub(super) fn check(client: &Value, records: &[&Record]) -> Result<(), &'static str> {
    check_decisions(client, records)
}

/// Staged common-core entry point; does not grant acceptance on its own.
#[allow(dead_code)]
pub(crate) fn check_observed(
    contract: &observer::Contract,
    policy: &LiveDependencyPolicy,
    routing_bytes: &[u8],
    evidence_bytes: &[u8],
) -> Result<observer::CheckedObservation, &'static str> {
    if contract.work != aegis_core::routing_export::Work::CatastrophicCascade {
        return Err("topology_foreign_work");
    }
    observer::check(contract, policy, routing_bytes, evidence_bytes)
}

pub(super) fn check_decisions(client: &Value, records: &[&Record]) -> Result<(), &'static str> {
    let policy: LiveDependencyPolicy = super::decode(
        client
            .pointer("/relay/endpoint_bandit/dependency_policy")
            .ok_or("missing_installed_consumer")?,
    )?;
    let graph = aegis_core::research_topology::canonical_graph_digest(&policy)
        .map_err(|_| "graph_digest")?;
    let graph_hash: String = graph.0.iter().map(|byte| format!("{byte:02x}")).collect();
    policy
        .validate(policy.endpoint_nodes.len())
        .map_err(|_| "graph_policy")?;
    let mut contexts = BTreeSet::new();
    let mut prerank = BTreeSet::new();
    let mut preattempt = BTreeMap::<u64, Vec<usize>>::new();
    let mut observations = 0;
    let mut attempts = BTreeMap::new();
    let mut settled = BTreeSet::new();
    for record in records {
        if let RoutingEvent::Context { .. } = record.observation {
            if !contexts.insert(record.context) {
                return Err("graph_duplicate_context");
            }
            continue;
        }
        if !contexts.contains(&record.context) {
            return Err("graph_missing_context");
        }
        match &record.observation {
            RoutingEvent::Connectivity {
                phase,
                graph_sha256,
                eligible,
                admitted,
                anchors,
                stages,
                ..
            } => {
                if graph_sha256 != &graph_hash {
                    return Err("graph_digest_binding");
                }
                let (expected_admitted, expected_anchors, expected_stages) =
                    observer::reference(&policy, eligible).map_err(|_| "graph_eligibility")?;
                if expected_admitted != *admitted
                    || expected_anchors != *anchors
                    || expected_stages != *stages
                {
                    return Err("graph_live_stage_or_anchor_law");
                }
                match phase {
                    Phase::PreRank => {
                        // A new narrowing invalidates every older attempt ticket.
                        preattempt.remove(&record.context);
                        prerank.insert(record.context);
                    }
                    Phase::PreAttempt => {
                        if !prerank.contains(&record.context) {
                            return Err("graph_missing_prerank");
                        }
                        preattempt.insert(record.context, admitted.clone());
                    }
                }
                observations += 1;
            }
            RoutingEvent::Attempt { endpoint, attempt } => {
                let admitted = preattempt
                    .remove(&record.context)
                    .ok_or("graph_missing_preattempt")?;
                if !admitted.contains(endpoint) {
                    return Err("graph_anchor_loss_or_excluded_dial");
                }
                if attempts
                    .insert((record.context, *attempt), *endpoint)
                    .is_some()
                {
                    return Err("graph_duplicate_attempt");
                }
            }
            RoutingEvent::Outcome {
                endpoint, attempt, ..
            } => {
                if attempts.get(&(record.context, *attempt)) != Some(endpoint)
                    || !settled.insert((record.context, *attempt))
                {
                    return Err("graph_foreign_or_duplicate_outcome");
                }
            }
            RoutingEvent::Evidence {
                endpoint, attempt, ..
            } => {
                if attempts.get(&(record.context, *attempt)) != Some(endpoint) {
                    return Err("graph_foreign_late_evidence");
                }
            }
            _ => return Err("foreign_routing_work"),
        }
    }
    if observations < super::MIN_SAMPLES {
        return Err("insufficient_or_excessive_sample");
    }
    // Attestation/failure/recovery/metrics and external dials are not established
    // by this reference replay. The parent retains the full acceptance gap.
    Ok(())
}
