//! Signed work-specific correspondence inputs, never a full PLAN certificate.
use super::{custody::VerifiedCustody, Artifact, Case, Observation, Work};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(tag = "work", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Inputs {
    NonStationaryBandits {
        registration: super::bandit_listener_custody::Registration,
        listener: Artifact,
    },
    PoissonPacketChannels {
        directions: [PoissonInputs; 2],
    },
    ErrorAndAttackTolerance {
        contract: super::catastrophic_cascade::observer::Contract,
        evidence: Artifact,
    },
    CatastrophicCascade {
        contract: super::catastrophic_cascade::observer::Contract,
        evidence: Artifact,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PoissonInputs {
    independent_service: Artifact,
    captures: Vec<Artifact>,
}

impl Inputs {
    pub(super) fn bind(
        &self,
        case: &Case,
        observation: &Observation,
        plan: &str,
        client_binary: &str,
        interval: [u64; 2],
        population: &super::acceptance::Population,
    ) -> Result<(), &'static str> {
        let [begin, end] = interval;
        let valid = match self {
            Self::NonStationaryBandits {
                registration: r,
                listener,
            } => {
                case.work == Work::NonStationaryBandits
                    && r.run_sha256 == super::digest(case.run_id.as_bytes())
                    && r.client_binary_sha256 == client_binary
                    && observation.process_export.as_ref().map(|a| &a.sha256)
                        == Some(&r.process_export_sha256)
                    && r.listener_export_sha256 == listener.sha256
                    && r.capture_start_ns == begin
                    && r.capture_end_ns == end
                    && r.trials as u64 == population.started
            }
            Self::PoissonPacketChannels { .. } => case.work == Work::PoissonPacketChannels,
            Self::ErrorAndAttackTolerance { contract: c, .. }
            | Self::CatastrophicCascade { contract: c, .. } => {
                let expected = match self {
                    Self::ErrorAndAttackTolerance { .. } => Work::ErrorAndAttackTolerance,
                    _ => Work::CatastrophicCascade,
                };
                let routing_work = match expected {
                    Work::ErrorAndAttackTolerance => {
                        aegis_core::routing_export::Work::ErrorAndAttackTolerance
                    }
                    _ => aegis_core::routing_export::Work::CatastrophicCascade,
                };
                case.work == expected
                    && c.work == routing_work
                    && c.run_id == case.run_id
                    && c.preregistration_sha256 == plan
                    && c.capture_sha256 == case.inputs["capture"].sha256
                    && c.inventory_sha256 == case.inputs["inventory"].sha256
                    && c.capture_begin_unix.checked_mul(1_000_000_000) == Some(begin)
                    && c.capture_end_unix.checked_mul(1_000_000_000) == Some(end)
                    && c.trials.len() == population.trials.len()
                    && c.trials
                        .iter()
                        .all(|t| population.trials.contains_key(&t.id))
            }
        };
        if !valid {
            return Err("work_custody_binding");
        }
        Ok(())
    }
}

fn read(artifact: &Artifact) -> Result<Vec<u8>, &'static str> {
    super::hash_file(artifact)?;
    let bytes = super::read_bounded(&artifact.path, super::MAX_BINARY)
        .map_err(|_| "work_custody_unreadable")?;
    if super::digest(&bytes) != artifact.sha256 {
        return Err("input_hash_mismatch");
    }
    Ok(bytes)
}

pub(super) fn bandits(
    client: &serde_json::Value,
    process: &[u8],
    custody: &VerifiedCustody,
) -> Result<(), &'static str> {
    if let Some(Inputs::NonStationaryBandits {
        registration,
        listener,
    }) = &custody.work_evidence
    {
        super::bandit_listener_custody::verify(client, process, &read(listener)?, registration)?;
    }
    // Correspondence alone does not establish pre-capture design, precision or
    // installed native wire/time equivalence. Do not construct full evidence.
    Err("bandit_independent_listener_churn_trial_join_precision_and_native_wire_gate_missing")
}

pub(super) fn poisson(
    diagnostics: &[super::poisson_packet_channels::Diagnostic; 2],
    custody: &VerifiedCustody,
) -> Result<(), &'static str> {
    if let Some(Inputs::PoissonPacketChannels { directions }) = &custody.work_evidence {
        for (inputs, diagnostic) in directions.iter().zip(diagnostics) {
            if super::digest(&read(&inputs.independent_service)?)
                != diagnostic.independent_service_sha256
                || inputs.captures.len() != diagnostic.retained_capture_sha256.len()
            {
                return Err("poisson_independent_custody_binding");
            }
            for (capture, hash) in inputs
                .captures
                .iter()
                .zip(&diagnostic.retained_capture_sha256)
            {
                if super::digest(&read(capture)?) != *hash {
                    return Err("poisson_independent_custody_binding");
                }
            }
        }
    }
    Err("poisson_complete_source_service_decode_control_and_capture_custody_missing")
}

pub(super) fn topology(
    work: Work,
    client: &serde_json::Value,
    process: &[u8],
    custody: &VerifiedCustody,
) -> Result<(), &'static str> {
    let Some(inputs) = &custody.work_evidence else {
        return Err("topology_independent_observer_contract_missing");
    };
    let policy = super::decode(
        client
            .pointer("/relay/endpoint_bandit/dependency_policy")
            .ok_or("missing_installed_consumer")?,
    )?;
    match (work, inputs) {
        (Work::ErrorAndAttackTolerance, Inputs::ErrorAndAttackTolerance { contract, evidence }) => {
            super::error_and_attack_tolerance::check_observed(
                contract,
                &policy,
                process,
                &read(evidence)?,
            )?;
        }
        (Work::CatastrophicCascade, Inputs::CatastrophicCascade { contract, evidence }) => {
            super::catastrophic_cascade::check_observed(
                contract,
                &policy,
                process,
                &read(evidence)?,
            )?;
        }
        _ => return Err("work_custody_binding"),
    }
    Err("topology_frozen_fault_design_population_outcomes_and_precision_missing")
}
