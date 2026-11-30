use super::privacy_export;
use aegis_core::traffic_privacy::{
    adaptive_channel::AdaptiveSettings,
    research_export::{Event, ExportWork, Purpose, Row},
};
use serde_json::Value;

pub(super) fn check(settings: &Value, data: &Value) -> Result<(), &'static str> {
    diagnostic(settings, data)?;
    // Relay reception is not the client's actual read boundary. Runtime has no
    // secret labels: held-out labels MUST come from a separate calibrated unit.
    Err("client_export_missing")
}

pub(super) fn full_criterion(
    o: &super::Observation,
    p: &super::preregistration::VerifiedPlan,
) -> Result<super::acceptance::FullCriterionEvidence, &'static str> {
    super::privacy_criterion::full(super::Work::PrivacyAgainstStatisticalInference, o, p)
}

pub(super) fn diagnostic(settings: &Value, data: &Value) -> Result<usize, &'static str> {
    let s: AdaptiveSettings = super::decode(settings)?;
    privacy_export::diagnostic_sessions(
        data,
        ExportWork::PrivacyAgainstStatisticalInference,
        |rows| diagnostic_session(&s, rows),
    )
    .map(|counts| counts.into_iter().sum())
}

fn diagnostic_session(s: &AdaptiveSettings, rows: &[Row]) -> Result<usize, &'static str> {
    let descriptor = privacy_export::hex(&s.descriptor().map_err(|_| "adaptive_profile")?);
    let mut law = None;
    let mut sampler_directions = [false; 2];
    let mut counts = Vec::new();
    let mut draws = std::collections::BTreeMap::new();
    let mut emitted = 0;
    let mut received_records = 0u64;
    let mut ends = [false; 2];
    for row in rows {
        match &row.observation {
            Event::Sampler {
                profile,
                kernel,
                class: 0,
                purpose: Purpose::Adaptive,
                law: l,
            } if !sampler_directions[row.direction as usize] => {
                privacy_export::sampler(l)?;
                if *profile != descriptor
                    || *kernel
                        != super::digest(&serde_json::to_vec(l).map_err(|_| "sampler_schema")?)
                    || l.rows != s.length_bin_upper.len()
                    || l.outputs != s.actions.len()
                    || l.secrets != s.joint_counts.len()
                {
                    return Err("adaptive_profile_or_kernel");
                }
                let total: u64 = s.joint_counts.iter().flatten().sum();
                for (p, n) in l.input_joint.iter().zip(s.joint_counts.iter().flatten()) {
                    if !super::close(*p, *n as f64 / total as f64) {
                        return Err("adaptive_training_substitution");
                    }
                }
                sampler_directions[row.direction as usize] = true;
                if row.direction == 1 {
                    counts = vec![vec![0; l.outputs]; l.rows];
                    law = Some(l);
                }
            }
            Event::Draw {
                record,
                class: 0,
                read_bytes,
                row: bin,
                action,
            } if row.direction == 1 && !ends[1] => {
                let l = law.ok_or("adaptive_missing_sampler")?;
                let actual = s
                    .length_bin_upper
                    .iter()
                    .position(|u| *read_bytes > 0 && *read_bytes <= usize::from(*u));
                if actual != Some(*bin)
                    || *action >= l.outputs
                    || draws.insert(*record, *read_bytes).is_some()
                    || *record != counts.iter().flatten().sum::<u64>()
                {
                    return Err("adaptive_read_action_or_sequence");
                }
                counts[*bin][*action] += 1;
            }
            Event::Record {
                record,
                received: false,
                data_bytes,
            } if row.direction == 1 && !ends[1] => {
                if *record != emitted as u64 || draws.get(record) != Some(data_bytes) {
                    return Err("adaptive_missing_draw_or_write");
                }
                emitted += 1;
            }
            Event::Record {
                record,
                received: true,
                data_bytes,
            } if row.direction == 0 && !ends[0] => {
                if *record != received_records
                    || *data_bytes == 0
                    || *data_bytes > s.payload_bytes()
                {
                    return Err("adaptive_received_record_sequence");
                }
                received_records += 1;
            }
            Event::End { record, received }
                if *received == (row.direction == 0) && !ends[row.direction as usize] =>
            {
                if row.direction == 1 && *record != emitted as u64 {
                    return Err("adaptive_end_sequence");
                }
                if row.direction == 0 && *record != received_records {
                    return Err("adaptive_end_sequence");
                }
                ends[row.direction as usize] = true;
            }
            Event::Started | Event::Outcome { .. } => {}
            _ => return Err("adaptive_foreign_event_or_direction"),
        }
    }
    if !ends.iter().all(|e| *e) || !sampler_directions.iter().all(|v| *v) || draws.len() != emitted
    {
        return Err("adaptive_incomplete_records");
    }
    privacy_export::frequencies(&counts, law.ok_or("adaptive_missing_sampler")?)?;
    Ok(emitted)
}
