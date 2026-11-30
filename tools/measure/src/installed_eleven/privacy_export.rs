//! Strict reader of the native producer's JSONL, not a normalized histogram.
use aegis_core::traffic_privacy::research_export::{
    Event, ExportWork, Outcome, Row, SCHEMA, VERSION,
};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn sessions(
    data: &Value,
    work: ExportWork,
) -> Result<BTreeMap<u64, Vec<Row>>, &'static str> {
    let mut sessions: BTreeMap<u64, Vec<Row>> = BTreeMap::new();
    let mut sequence = 0;
    let mut previous_clock = 0;
    super::export_input::for_each_line(
        data,
        "process_export_jsonl",
        "process_export_file",
        |line| {
            if sequence >= super::MAX_SAMPLES {
                return Err("process_export_size");
            }
            let row: Row = serde_json::from_str(line).map_err(|_| "process_export_schema")?;
            if row.schema != SCHEMA
                || row.version != VERSION
                || row.work != work
                || row.domain != "inner_record"
                || row.direction > 1
                || row.sequence != sequence as u64
                || row.monotonic_ns < previous_clock
            {
                return Err("process_export_identity_or_gap");
            }
            previous_clock = row.monotonic_ns;
            let rows = sessions.entry(row.session).or_default();
            if let Some(previous) = rows.last() {
                if row.monotonic_ns < previous.monotonic_ns
                    || matches!(previous.observation, Event::Outcome { .. })
                {
                    return Err("process_export_session_or_order");
                }
            }
            if rows.is_empty() != matches!(row.observation, Event::Started) {
                return Err("process_export_missing_or_duplicate_start");
            }
            rows.push(row);
            sequence += 1;
            Ok(())
        },
    )?;
    if sessions.is_empty() {
        return Err("process_export_missing_or_duplicate_start");
    }
    if sessions.keys().copied().ne(0..sessions.len() as u64) {
        return Err("process_export_session_identity_gap");
    }
    // Missing terminals are retained, NOT silently dropped. Complete/failed/
    // unfinished populations are available to a full-law adapter separately.
    Ok(sessions)
}

/// Legacy diagnostic adapters run independently for every session. No pooling
/// across sessions, classes, models or failures to meet the diagnostic floor.
pub(super) fn diagnostic_sessions<T>(
    data: &Value,
    work: ExportWork,
    mut check: impl FnMut(&[Row]) -> Result<T, &'static str>,
) -> Result<Vec<T>, &'static str> {
    let sessions = sessions(data, work)?;
    let mut results = Vec::new();
    for rows in sessions.values() {
        match rows.last().map(|r| &r.observation) {
            Some(Event::Outcome {
                outcome: Outcome::Complete,
            }) => {}
            Some(Event::Outcome { .. }) => return Err("process_export_refused_or_cancelled"),
            _ => return Err("process_export_missing_terminal"),
        }
        results.push(check(rows)?);
    }
    Ok(results)
}

pub(super) fn sampler(
    law: &aegis_core::traffic_privacy::rate_distortion::FiniteSamplerLaw,
) -> Result<(), &'static str> {
    crate::privacy_sampler_check::check(law)
        .map(|_| ())
        .map_err(|_| "process_export_sampler_grid")
}

pub(super) fn frequencies(
    counts: &[Vec<u64>],
    law: &aegis_core::traffic_privacy::rate_distortion::FiniteSamplerLaw,
) -> Result<(), &'static str> {
    for (row, observed) in counts.iter().enumerate() {
        if !law.active_rows[row] {
            continue;
        }
        let n: u64 = observed.iter().sum();
        if n < super::MIN_SAMPLES as u64 {
            return Err("process_export_insufficient_active_row");
        }
        for (action, count) in observed.iter().enumerate() {
            let expected = law.counts[row * law.outputs + action];
            if expected == 0 && *count != 0 {
                return Err("process_export_zero_support");
            }
            if (*count as f64 / n as f64 - expected as f64 / law.denominator as f64).abs() > 0.10 {
                return Err("process_export_frequency");
            }
        }
    }
    Ok(())
}
