use aegis_core::research_export::{Boundary, Event, Outcome, ResearchWork};
use serde_json::Value;
use std::collections::VecDeque;

/// These are obligations for the common acceptance gate, not assertions made by
/// a process export. A local contract deliberately has no Internet-service gate.
pub(super) const REQUIREMENTS: &[&str] = &[
    "independently_bound_installed_peers_profiles_and_export_bytes",
    "complete_trial_population_including_refused_cancelled_and_zero_byte_streams",
    "independent_direction_session_and_full_interval_correspondence",
    "original_cap_enforcement_including_failure_and_cancellation_paths",
    "frozen_local_scope_workload_horizon_and_precision_plan_before_capture",
];

#[derive(Debug, serde::Serialize)]
pub(super) struct LocalContractEvidence {
    pub streams: Vec<LocalStreamEvidence>,
    pub admissions: usize,
    pub requirements: &'static [&'static str],
    /// Merely algebra over the configured parameters, NOT measured service.
    pub conditional_bounds: aegis_core::traffic_privacy::network_calculus_guard::ConditionalBounds,
}

#[derive(Debug, serde::Serialize)]
pub(super) struct LocalStreamEvidence {
    pub stream: u64,
    pub bytes: u64,
    pub peak_accepted_not_flushed: u64,
    pub peak_admitted_not_flushed: u64,
    pub max_original_residence_ns: u64,
    pub terminal_ns: u64,
}

/// Exact interval custody; never expands a byte range into per-byte objects.
pub(super) fn check(settings: &Value, data: &Value) -> Result<(), &'static str> {
    let evidence = local_contract(settings, data)?;
    // Retain the legacy diagnostic floor. The typed local proof does not turn
    // this engineering constant into a preregistered acceptance sample size.
    if evidence.admissions < super::MIN_SAMPLES {
        return Err("insufficient_samples");
    }
    Ok(())
}

/// Replay the deterministic local contract. Success is evidence for the common
/// gate, never an installation/population attestation or a peer-delivery bound.
pub(super) fn local_contract(
    settings: &Value,
    data: &Value,
) -> Result<LocalContractEvidence, &'static str> {
    let full: aegis_core::carrier_runtime::PrivacySettings = super::decode(settings)?;
    full.validate()
        .map_err(|_| "network_calculus_full_profile")?;
    let p: aegis_core::traffic_privacy::network_calculus_guard::Settings = super::decode(
        settings
            .get("arrival_envelope")
            .ok_or("network_calculus_full_profile_required")?,
    )?;
    let configured_cap = settings
        .get("max_queue_delay_ms")
        .and_then(Value::as_u64)
        .and_then(|ms| ms.checked_mul(1_000_000))
        .ok_or("network_calculus_original_config_cap")?;
    p.validate().map_err(|_| "network_calculus_profile")?;
    let streams = super::raw_export::streams(data, ResearchWork::NetworkCalculus)?;
    let mut samples = 0;
    let mut evidence = Vec::new();
    for (&stream, rows) in &streams {
        let mut totals = [0u64; 3];
        let mut accepted = VecDeque::new();
        let cap = u128::from(p.burst_bytes) * 1_000_000_000;
        let mut tokens = cap;
        let mut last = 0;
        let mut residence_cap = None;
        let (mut peak_accepted, mut peak_admitted, mut max_residence) = (0, 0, 0);
        for row in rows {
            match row.event {
                Event::Range {
                    boundary,
                    offset,
                    bytes,
                    residence_cap_ns,
                } => {
                    if bytes == 0
                        || residence_cap_ns == 0
                        || residence_cap_ns != configured_cap
                        || residence_cap.is_some_and(|cap| cap != residence_cap_ns)
                    {
                        return Err("network_calculus_range_or_cap");
                    }
                    residence_cap = Some(residence_cap_ns);
                    let cell = match boundary {
                        Boundary::Accepted => 0,
                        Boundary::Admitted => 1,
                        Boundary::Flushed => 2,
                    };
                    if totals[cell] != offset {
                        return Err("network_calculus_missing_or_reordered_range");
                    }
                    totals[cell] = offset
                        .checked_add(bytes)
                        .ok_or("network_calculus_overflow")?;
                    match boundary {
                        Boundary::Accepted => {
                            accepted.push_back((offset, totals[0], row.monotonic_ns));
                        }
                        Boundary::Admitted => {
                            if totals[1] > totals[0] {
                                return Err("network_calculus_unaccepted_admission");
                            }
                            tokens = (tokens
                                + u128::from(row.monotonic_ns - last)
                                    * u128::from(p.arrival_rate_bytes_per_second))
                            .min(cap);
                            let charge = u128::from(bytes) * 1_000_000_000;
                            tokens = tokens
                                .checked_sub(charge)
                                .ok_or("network_calculus_token_bucket")?;
                            last = row.monotonic_ns;
                            samples += 1;
                        }
                        Boundary::Flushed => {
                            if totals[2] > totals[1] {
                                return Err("network_calculus_unadmitted_flush");
                            }
                            while let Some(&(start, end, stamp)) = accepted.front() {
                                // Only ranges intersecting this flush depart.
                                if start >= totals[2] {
                                    break;
                                }
                                if row
                                    .monotonic_ns
                                    .checked_sub(stamp)
                                    .is_none_or(|age| age > residence_cap_ns)
                                {
                                    return Err("network_calculus_original_residence");
                                }
                                max_residence = max_residence.max(row.monotonic_ns - stamp);
                                if end > totals[2] {
                                    break;
                                }
                                accepted.pop_front();
                            }
                        }
                    }
                    peak_accepted = peak_accepted.max(totals[0] - totals[2]);
                    peak_admitted = peak_admitted.max(totals[1] - totals[2]);
                }
                Event::End {
                    outcome: Outcome::Complete,
                    source_eof: true,
                    pending: 0,
                } if totals[0] > 0 && totals[0] == totals[1] && totals[1] == totals[2] => {}
                Event::Aborted | Event::End { .. } => {
                    return Err("network_calculus_failed_byte_disposition_and_cap_custody_missing");
                }
                _ => return Err("network_calculus_incomplete_or_foreign_event"),
            }
        }
        if !matches!(
            rows.last().map(|r| &r.event),
            Some(Event::End {
                outcome: Outcome::Complete,
                ..
            })
        ) {
            return Err("network_calculus_missing_terminal");
        }
        evidence.push(LocalStreamEvidence {
            stream,
            bytes: totals[0],
            peak_accepted_not_flushed: peak_accepted,
            peak_admitted_not_flushed: peak_admitted,
            max_original_residence_ns: max_residence,
            terminal_ns: rows
                .last()
                .ok_or("network_calculus_missing_terminal")?
                .monotonic_ns,
        });
    }
    if evidence.is_empty() || samples == 0 {
        return Err("network_calculus_empty_population");
    }
    // A measured lower service / installed custody witness remains separate;
    // no Internet guarantee follows from this complete local FIFO trace.
    Ok(LocalContractEvidence {
        streams: evidence,
        admissions: samples,
        requirements: REQUIREMENTS,
        conditional_bounds: p
            .theoretical_bounds()
            .map_err(|_| "network_calculus_profile")?,
    })
}

#[cfg(test)]
#[path = "network_calculus_tests.rs"]
mod tests;
