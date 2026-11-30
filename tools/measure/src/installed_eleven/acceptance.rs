//! Internal adapter API. Deliberately NOT deserializable: input booleans are not proof.
use super::{preregistration::VerifiedPlan, Work};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TrialOutcome {
    Complete,
    Refused,
    Unfinished,
}

pub(super) struct Population {
    pub trials: BTreeMap<u64, TrialOutcome>,
    pub started: u64,
    pub completed: u64,
    pub refused: u64,
    pub unfinished: u64,
    /// Every unit, including refused and unfinished, evaluated by the criterion.
    pub evaluated: u64,
}

pub(super) struct PrecisionResult {
    pub metric: String,
    pub samples: u64,
    pub achieved_half_width: f64,
}

/// Construct only after checking the ENTIRE corresponding PLAN row, including
/// frozen reference, split, strata, directions, limits and stopping rule. Neither
/// `check_law` nor any legacy diagnostic is allowed to construct this type.
pub(super) struct FullCriterionEvidence {
    pub work: Work,
    pub run_id: String,
    pub preregistration_sha256: String,
    pub population: Population,
    pub precision: Vec<PrecisionResult>,
}

pub(super) fn authorize(
    work: Work,
    run: &str,
    custody_valid: bool,
    bounded_law_pass: bool,
    plan: &VerifiedPlan,
    evidence: FullCriterionEvidence,
) -> Result<(), &'static str> {
    if work == Work::LowProbabilityDetectionOnAwgn {
        return Err("no_installed_awgn_consumer");
    }
    if !custody_valid {
        return Err("installed_custody_missing_or_invalid");
    }
    if !bounded_law_pass {
        return Err("bounded_law_failed");
    }
    if evidence.work != work
        || evidence.run_id != run
        || evidence.preregistration_sha256 != plan.sha256
        || plan.document.work != work
        || plan.document.run_id != run
    {
        return Err("full_criterion_work_run_or_preregistration_mismatch");
    }
    let p = &evidence.population;
    if p.started == 0
        || p.completed
            .checked_add(p.refused)
            .and_then(|n| n.checked_add(p.unfinished))
            != Some(p.started)
        || p.evaluated != p.started
    {
        return Err("omitted_or_inconsistent_population");
    }
    if p.trials.len() as u64 != p.started
        || p.trials
            .values()
            .filter(|v| **v == TrialOutcome::Complete)
            .count() as u64
            != p.completed
        || p.trials
            .values()
            .filter(|v| **v == TrialOutcome::Refused)
            .count() as u64
            != p.refused
        || p.trials
            .values()
            .filter(|v| **v == TrialOutcome::Unfinished)
            .count() as u64
            != p.unfinished
    {
        return Err("omitted_or_inconsistent_trial_identities");
    }
    if evidence.precision.len() != plan.document.metrics.len() {
        return Err("preregistered_metric_population_missing");
    }
    let mut seen = std::collections::BTreeSet::new();
    for result in &evidence.precision {
        let metric = plan
            .document
            .metrics
            .iter()
            .find(|m| m.metric == result.metric)
            .ok_or("foreign_preregistered_metric")?;
        if !seen.insert(&result.metric)
            || result.samples != metric.planned_samples
            || !result.achieved_half_width.is_finite()
            || result.achieved_half_width < 0.0
            || result.achieved_half_width > metric.max_half_width
        {
            return Err("preregistered_precision_not_met");
        }
    }
    Ok(())
}

/// Integration point for work-specific adapters. A verified common custody object
/// is necessary, but NOT sufficient: its population still needs an independently
/// checked join to the work's raw sessions/listeners/captures. The imported
/// partial adapters do not provide that join or a complete PLAN criterion.
/// Keep their successful partial proofs separate from FullCriterionEvidence;
/// privacy adapters require the complete paired measurement contract instead.
pub(super) fn full_criterion(
    case: &super::Case,
    observation: &super::Observation,
    custody: &super::custody::VerifiedCustody,
) -> Result<FullCriterionEvidence, &'static str> {
    let plan = &custody.plan;
    let work = case.work;
    if observation.work != work
        || observation.law_work != work
        || observation.run_id != case.run_id
        || plan.document.work != work
        || plan.document.run_id != case.run_id
        || case.preregistration.as_ref().map(|a| &a.sha256) != Some(&plan.sha256)
    {
        return Err("full_criterion_work_run_or_preregistration_mismatch");
    }
    // The custody verifier checked signature, all raw direction hashes, complete
    // capture interval, inventory, frozen chronology and the observer's roster.
    // Rehash/read the *bound* profiles rather than accepting a journal profile.
    match work {
        Work::NetworkCalculus | Work::BitTraps | Work::NetShaper => {
            let client = super::config(case, "client_config")?;
            let relay = super::config(case, "relay_config")?;
            let profile = client
                .pointer("/relay/authenticated_shaping")
                .ok_or("missing_client_profile")?;
            if Some(profile) != relay.pointer("/transport/authenticated_shaping") {
                return Err("profile_mismatch");
            }
            let settings: aegis_core::carrier_runtime::PrivacySettings = super::decode(profile)?;
            settings.validate().map_err(|_| "invalid_runtime_profile")?;
            let mut missing = None;
            for direction in &observation.directions {
                match work {
                    Work::NetworkCalculus => {
                        super::network_calculus::local_contract(profile, direction)?;
                    }
                    Work::BitTraps => {
                        let evidence = super::bit_traps::evidence(
                            profile
                                .get("bit_traps")
                                .ok_or("missing_installed_consumer")?,
                            direction,
                        )?;
                        missing = missing
                            .or(evidence.missing_law)
                            .or(evidence.missing_lifecycle);
                    }
                    Work::NetShaper => {
                        let evidence = super::net_shaper::evidence(
                            profile
                                .get("net_shaper")
                                .ok_or("missing_installed_consumer")?,
                            direction,
                        )?;
                        missing = missing
                            .or(evidence.missing_law)
                            .or(evidence.missing_lifecycle);
                    }
                    _ => unreachable!(),
                }
            }
            if let Some(reason) = missing {
                return Err(reason);
            }
            // Even signed wrappers are not a frozen experimental design or a
            // session-to-trial join. The core cannot certify these obligations
            // from hashes alone; absent producer/observer schemas must REFUSE.
            Err(match work {
                Work::NetworkCalculus =>
                    "network_calculus_frozen_workload_stream_trial_join_and_failed_cap_custody_missing",
                Work::BitTraps =>
                    "bit_traps_frozen_conditional_design_family_error_and_peer_lifecycle_custody_missing",
                Work::NetShaper =>
                    "net_shaper_frozen_tail_refusal_reference_reservation_retry_and_lifecycle_custody_missing",
                _ => unreachable!(),
            })
        }
        Work::NonStationaryBandits | Work::ErrorAndAttackTolerance | Work::CatastrophicCascade => {
            let client = super::config(case, "client_config")?;
            let export = observation
                .process_export
                .as_ref()
                .ok_or("bandit_raw_process_export_required")?;
            super::hash_file(export)?;
            let bytes = super::read_bounded(&export.path, super::MAX_BINARY)
                .map_err(|_| "routing_export_unreadable")?;
            if super::digest(&bytes) != export.sha256 {
                return Err("input_hash_mismatch");
            }
            // This repeats the local replay at the integration boundary, not an
            // estimator-only normalized direction supplied by an operator.
            super::routing::check(work, &client, export, &bytes)?;
            if work == Work::NonStationaryBandits {
                super::work_custody::bandits(&client, &bytes, custody)?;
            } else {
                super::work_custody::topology(work, &client, &bytes, custody)?;
            }
            // Both helpers currently refuse incomplete full criteria.
            Err("full_work_criterion_adapter_missing")
        }
        Work::PoissonPacketChannels => {
            let diagnostics = [
                super::poisson_packet_channels::diagnose(&observation.directions[0])?,
                super::poisson_packet_channels::diagnose(&observation.directions[1])?,
            ];
            super::work_custody::poisson(&diagnostics, custody)?;
            Err("full_work_criterion_adapter_missing")
        }
        Work::LowProbabilityDetectionOnAwgn => Err("no_installed_awgn_consumer"),
        Work::PrivacyAgainstStatisticalInference => {
            super::privacy_against_statistical_inference::full_criterion(observation, plan)
        }
        Work::RateDistortionForEncryptedTraffic => {
            super::rate_distortion_for_encrypted_traffic::full_criterion(observation, plan)
        }
        Work::MinimumEntropyCoupling => {
            super::minimum_entropy_coupling::full_criterion(observation, plan)
        }
    }
}
