use aegis_core::routing_export::Record;
use serde_json::Value;

pub(super) fn check(client: &Value, records: &[&Record]) -> Result<(), &'static str> {
    super::catastrophic_cascade::check_decisions(client, records)
}

/// Attack evidence cannot be reused as a cascade receipt (or vice versa).
#[allow(dead_code)]
pub(crate) fn check_observed(
    contract: &super::catastrophic_cascade::observer::Contract,
    policy: &aegis_core::research_topology::LiveDependencyPolicy,
    routing_bytes: &[u8],
    evidence_bytes: &[u8],
) -> Result<super::catastrophic_cascade::observer::CheckedObservation, &'static str> {
    if contract.work != aegis_core::routing_export::Work::ErrorAndAttackTolerance {
        return Err("topology_foreign_work");
    }
    super::catastrophic_cascade::observer::check(contract, policy, routing_bytes, evidence_bytes)
}
