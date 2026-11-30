//! Bounded BIT-TRAPS whole-sequence model and declared finite service-grid caller.
use aegis_core::traffic_privacy::bittraps::{
    finite_stream_law, model_from_profile, optimize_service_grid, BitTrapsConfig,
    FiniteArrivalSource, FiniteStreamModel, ProfileStreamReport,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(untagged)]
pub enum Request {
    ProfileBound(ProfileRequest),
    Unbound(UnboundRequest),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRequest {
    pub source: FiniteArrivalSource,
    pub profiles: Vec<BitTrapsConfig>,
    pub max_padding: f64,
    pub max_queue_area: f64,
    pub max_tail: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnboundRequest {
    pub model: FiniteStreamModel,
    pub candidates: Vec<Vec<(usize, f64)>>,
    pub max_padding: f64,
    pub max_queue_area: f64,
    pub max_tail: f64,
}

pub fn analyze(request: Request) -> io::Result<Value> {
    match request {
        Request::ProfileBound(request) => analyze_profiles(request),
        Request::Unbound(request) => analyze_unbound(request),
    }
}

fn analyze_profiles(r: ProfileRequest) -> io::Result<Value> {
    let refuse = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "profile grid exceeds admission",
        )
    };
    if r.profiles.is_empty()
        || r.profiles.len() > 32
        || [r.max_padding, r.max_queue_area, r.max_tail]
            .iter()
            .any(|v| !v.is_finite() || *v < 0.0)
    {
        return Err(refuse());
    }
    // Admit aggregate work before any path enumeration.
    let mut work = 0usize;
    let mut models = Vec::new();
    for p in &r.profiles {
        let model = model_from_profile(p, r.source.clone())?;
        let settings: aegis_core::traffic_privacy::bittraps::BitTrapsSettings = p.clone().into();
        let paths = r
            .source
            .arrival_sizes
            .len()
            .checked_mul(settings.service.len())
            .and_then(|n| n.checked_pow(p.slots()))
            .ok_or_else(refuse)?;
        work = work
            .checked_add(paths)
            .filter(|n| *n <= 1_048_576)
            .ok_or_else(refuse)?;
        models.push(model);
    }
    let mut best: Option<(usize, ProfileStreamReport)> = None;
    for (i, m) in models.iter().enumerate() {
        let report = m.analyze()?;
        let law = &report.law;
        if law.overflow_reachable
            || law.expected_padding_bytes > r.max_padding
            || law.expected_queue_area_byte_slots > r.max_queue_area
            || law.expected_tail_bytes > r.max_tail
        {
            continue;
        }
        if best.as_ref().is_none_or(|(_, b)| {
            law.joint_sequence_mutual_information_bits
                < b.law.joint_sequence_mutual_information_bits - 1e-12
                || (law.joint_sequence_mutual_information_bits
                    - b.law.joint_sequence_mutual_information_bits)
                    .abs()
                    <= 1e-12
                    && law.expected_queue_area_byte_slots < b.law.expected_queue_area_byte_slots
        }) {
            best = Some((i, report));
        }
    }
    let (index, selected) = best.ok_or_else(refuse)?;
    Ok(json!({
        "schema": "aegis_bittraps_profile_grid_v1", "selected_candidate": index,
        "selected": selected, "enumeration_work": work,
        "stationary_rate_proven": false, "target_network_measured": false,
        "installed_runtime": false, "beta_exit": false,
    }))
}

fn analyze_unbound(request: UnboundRequest) -> io::Result<Value> {
    let refuse = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "finite stream grid work exceeds admission",
        )
    };
    let m = &request.model;
    if m.horizon > 6 || request.candidates.is_empty() || request.candidates.len() > 32 {
        return Err(refuse());
    }
    // Admission precedes every enumeration, including the baseline. Bound total
    // work across all candidates, not just each individually valid subproblem.
    let mut total = 0usize;
    for service_count in
        std::iter::once(m.service.len()).chain(request.candidates.iter().map(Vec::len))
    {
        let paths = m
            .arrival_sizes
            .len()
            .checked_mul(service_count)
            .and_then(|x| x.checked_pow(m.horizon as u32))
            .ok_or_else(refuse)?;
        total = total
            .checked_add(paths)
            .filter(|n| *n <= 1_048_576)
            .ok_or_else(refuse)?;
    }
    let baseline = finite_stream_law(m)?;
    let (index, selected) = optimize_service_grid(
        m,
        &request.candidates,
        request.max_padding,
        request.max_queue_area,
        request.max_tail,
    )?;
    Ok(json!({
        "schema": "aegis_bittraps_finite_stream_grid_v1",
        "scope": "whole finite Markov sequence law with observable overflow; declared finite grid only",
        "baseline": baseline, "selected_candidate": index, "selected": selected,
        "candidate_service": request.candidates[index], "enumeration_work": total,
        "runtime_profile_bound": false, "runtime_backpressure_modeled": false,
        "stationary_rate_proven": false, "target_network_measured": false,
        "installed_runtime": false, "beta_exit": false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_profile_is_executable_and_descriptor_bound() {
        let request = json!({
            "source": {"arrival_sizes": [2], "initial": [1.0], "transition": [[1.0]]},
            "profiles": [
                {"slots": 2, "cadence_ms": 10, "io_timeout_ms": 5, "queue_cap": 4, "service": [[0, 1]]},
                {"slots": 2, "cadence_ms": 10, "io_timeout_ms": 5, "queue_cap": 4, "service": [[2, 3]]}
            ],
            "max_padding": 0.0, "max_queue_area": 4.0, "max_tail": 0.0
        });
        let report = analyze(serde_json::from_value(request).unwrap()).unwrap();
        assert_eq!(report["selected_candidate"], 1);
        let p: BitTrapsConfig =
            serde_json::from_value(report["selected"]["profile"].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(p.descriptor_sha256()).unwrap(),
            report["selected"]["descriptor_sha256"]
        );
        assert_eq!(report["selected"]["service_weights"], json!([[2, 3]]));
        assert_eq!(report["selected"]["runtime_backpressure_modeled"], false);
        let mut substituted = serde_json::to_value(&p).unwrap();
        substituted["service"] = json!([[2, 4]]);
        let substituted: BitTrapsConfig = serde_json::from_value(substituted).unwrap();
        assert_ne!(substituted.descriptor_sha256(), p.descriptor_sha256());
    }
}
