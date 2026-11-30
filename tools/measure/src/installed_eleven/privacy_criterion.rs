//! No native peer exporter currently establishes custody for PASI, Liu or MEC.
//! Operator JSON and signed hashes must never stand in for sampler provenance.
use super::{acceptance::FullCriterionEvidence, preregistration::VerifiedPlan, *};

pub(super) fn check_input(_: Work, _: &Value, _: &Value) -> Result<(), &'static str> {
    Err("client_export_missing")
}

pub(super) fn full(
    _: Work,
    _: &Observation,
    _: &VerifiedPlan,
) -> Result<FullCriterionEvidence, &'static str> {
    Err("client_export_missing")
}

pub(super) fn entropy_report(_: &Observation, _: &VerifiedPlan) -> Result<Value, &'static str> {
    Err("client_export_missing")
}

// Deliberately separate from every production dispatcher, including test builds.
#[cfg(test)]
#[path = "privacy_criterion_synthetic.rs"]
pub(super) mod synthetic;
