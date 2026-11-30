//! Frozen design, not the diagnostic 64-event / 0.10 defaults.
use super::{digest, hash_file, hash_valid, read_bounded, Artifact, Work, MAX_JSON};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metric {
    pub metric: String,
    pub sample_unit: String,
    pub planned_samples: u64,
    pub max_half_width: f64,
    pub acceptance_limit: f64,
    pub effect_size: f64,
    pub alpha: f64,
    pub power: f64,
    pub method: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    pub schema: String,
    pub version: u8,
    pub work: Work,
    pub run_id: String,
    pub frozen_unix_ns: u64,
    pub workload_sha256: String,
    pub reference_sha256: String,
    pub split_sha256: String,
    pub strata_sha256: String,
    pub directions: [u8; 2],
    pub public_horizon_ns: u64,
    pub stopping_rule: String,
    pub metrics: Vec<Metric>,
}

pub(super) struct VerifiedPlan {
    pub sha256: String,
    pub document: Document,
}

impl Document {
    pub fn validate(&self, work: Work, run: &str, start: u64) -> Result<(), &'static str> {
        if self.schema != "aegis.installed-preregistration"
            || self.version != 1
            || self.work != work
            || self.run_id != run
            || !super::run_id_valid(&self.run_id)
            || self.frozen_unix_ns == 0
            || self.frozen_unix_ns >= start
            || self.directions != [0, 1]
            || self.public_horizon_ns == 0
            || self.stopping_rule != "fixed_sample_and_horizon_no_optional_stopping"
            || [
                &self.workload_sha256,
                &self.reference_sha256,
                &self.split_sha256,
                &self.strata_sha256,
            ]
            .iter()
            .any(|h| !hash_valid(h))
        {
            return Err("preregistration_identity_chronology_or_design");
        }
        let mut names = std::collections::BTreeSet::new();
        if self.metrics.is_empty() || self.metrics.len() > 128 {
            return Err("preregistration_metrics");
        }
        for m in &self.metrics {
            if m.metric.is_empty()
                || m.metric.len() > 128
                || !m.metric.is_ascii()
                || !names.insert(&m.metric)
                || m.sample_unit.is_empty()
                || m.sample_unit.len() > 128
                || m.method.is_empty()
                || m.method.len() > 4096
                || m.planned_samples == 0
                || !m.max_half_width.is_finite()
                || m.max_half_width <= 0.0
                || !m.acceptance_limit.is_finite()
                || !m.effect_size.is_finite()
                || m.effect_size <= 0.0
                || !m.alpha.is_finite()
                || !(0.0..1.0).contains(&m.alpha)
                || m.alpha == 0.0
                || !m.power.is_finite()
                || !(0.0..1.0).contains(&m.power)
                || m.power <= m.alpha
            {
                return Err("preregistration_metric_precision_or_power");
            }
        }
        Ok(())
    }
}

pub(super) fn load(
    artifact: &Artifact,
    work: Work,
    run: &str,
    start: u64,
) -> Result<VerifiedPlan, &'static str> {
    hash_file(artifact)?;
    let bytes = read_bounded(&artifact.path, MAX_JSON).map_err(|_| "preregistration_unreadable")?;
    if digest(&bytes) != artifact.sha256 {
        return Err("preregistration_hash_mismatch");
    }
    let document: Document =
        super::strict_json::from_slice(&bytes).map_err(|_| "preregistration_schema")?;
    document.validate(work, run, start)?;
    Ok(VerifiedPlan {
        sha256: artifact.sha256.clone(),
        document,
    })
}

#[cfg(test)]
pub(super) fn test_document() -> Document {
    serde_json::from_value(serde_json::json!({
        "schema":"aegis.installed-preregistration","version":1,"work":"bit_traps","run_id":"synthetic",
        "frozen_unix_ns":1,"workload_sha256":"a".repeat(64),"reference_sha256":"b".repeat(64),
        "split_sha256":"c".repeat(64),"strata_sha256":"d".repeat(64),"directions":[0,1],
        "public_horizon_ns":100,"stopping_rule":"fixed_sample_and_horizon_no_optional_stopping",
        "metrics":[{"metric":"conditional_service","sample_unit":"per_direction_stratum","planned_samples":1000,
        "max_half_width":0.02,"acceptance_limit":0.02,"effect_size":0.03,"alpha":0.05,"power":0.9,
        "method":"synthetic fixture only; not a scientific design"}]
    }))
    .unwrap()
}

#[cfg(test)]
pub(super) fn test_plan() -> VerifiedPlan {
    VerifiedPlan {
        sha256: "a".repeat(64),
        document: test_document(),
    }
}
