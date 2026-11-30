use super::privacy_export;
use aegis_core::traffic_privacy::{
    liu_channel::LiuSettings,
    research_export::{Event, ExportWork, Purpose, Row},
};
use serde_json::Value;

pub(super) fn check(settings: &Value, data: &Value) -> Result<(), &'static str> {
    diagnostic(settings, data)?;
    Err("client_export_missing")
}

pub(super) fn full_criterion(
    o: &super::Observation,
    p: &super::preregistration::VerifiedPlan,
) -> Result<super::acceptance::FullCriterionEvidence, &'static str> {
    super::privacy_criterion::full(super::Work::RateDistortionForEncryptedTraffic, o, p)
}

/// Real read and output empirical CDFs, separately for the current class. No
/// absolute paired-length cost is substituted for Wasserstein distance.
pub(super) fn diagnostic(settings: &Value, data: &Value) -> Result<f64, &'static str> {
    let s: LiuSettings = super::decode(settings)?;
    privacy_export::diagnostic_sessions(
        data,
        ExportWork::RateDistortionForEncryptedTraffic,
        |rows| diagnostic_session(&s, rows),
    )
    .map(|distortions| distortions.into_iter().fold(0.0, f64::max))
}

fn diagnostic_session(s: &LiuSettings, rows: &[Row]) -> Result<f64, &'static str> {
    let profile = privacy_export::hex(&s.descriptor().map_err(|_| "liu_profile")?);
    let p = s.payload_bytes();
    let mut laws = [None, None];
    let mut class = None;
    let mut kernel = None;
    let mut counts = vec![vec![0u64; p]; s.class_weights.len() * p];
    let mut inputs = vec![vec![0u64; p]; s.class_weights.len()];
    let mut outputs = inputs.clone();
    let mut draws = std::collections::BTreeMap::new();
    let mut emitted = 0u64;
    let mut received_records = 0u64;
    let mut ends = [false; 2];
    for row in rows {
        let d = row.direction as usize;
        match &row.observation {
            Event::Sampler {
                profile: actual,
                kernel: k,
                class: c,
                purpose,
                law,
            } if laws[d].is_none() => {
                privacy_export::sampler(law)?;
                if *actual != profile
                    || !super::hash_valid(k)
                    || *c >= s.class_weights.len()
                    || law.rows != counts.len()
                    || law.outputs != p
                    || law.secrets != s.class_weights.len()
                    || class.is_some_and(|v| v != *c)
                    || kernel.is_some_and(|v| v != k)
                    || !matches!(purpose, Purpose::Tcp | Purpose::Udp | Purpose::PolicyAck)
                    || (*purpose == Purpose::PolicyAck && *c != usize::from(s.policy_ack_class))
                {
                    return Err("liu_context_or_kernel");
                }
                class = Some(*c);
                kernel = Some(k);
                laws[d] = Some(law);
            }
            Event::Draw {
                record,
                class: c,
                read_bytes,
                row: r,
                action,
            } if d == 1 && !ends[1] => {
                if class != Some(*c)
                    || !(1..=p).contains(read_bytes)
                    || *action >= p
                    || *action + 1 < *read_bytes
                    || *r != *c * p + *read_bytes - 1
                    || draws.insert(*record, *read_bytes).is_some()
                    || *record != counts.iter().flatten().sum::<u64>()
                {
                    return Err("liu_class_read_action");
                }
                counts[*r][*action] += 1;
                inputs[*c][*read_bytes - 1] += 1;
                outputs[*c][*action] += 1;
            }
            Event::Record {
                record,
                received: false,
                data_bytes,
            } if d == 1 && !ends[1] => {
                if *record != emitted || draws.get(record) != Some(data_bytes) {
                    return Err("liu_missing_draw_or_write");
                }
                emitted += 1;
            }
            Event::Record {
                record,
                received: true,
                data_bytes,
            } if d == 0 && !ends[0] => {
                if *record != received_records || !(1..=p).contains(data_bytes) {
                    return Err("liu_received_record_sequence");
                }
                received_records += 1;
            }
            Event::End { record, received } if *received == (d == 0) && !ends[d] => {
                if d == 1 && *record != emitted {
                    return Err("liu_end_sequence");
                }
                if d == 0 && *record != received_records {
                    return Err("liu_end_sequence");
                }
                ends[d] = true;
            }
            Event::Started | Event::Outcome { .. } => {}
            _ => return Err("liu_foreign_event_or_direction"),
        }
    }
    if !ends.iter().all(|e| *e) || draws.len() as u64 != emitted || laws.iter().any(|l| l.is_none())
    {
        return Err("liu_incomplete_records");
    }
    let c = class.ok_or("liu_missing_context")?;
    // Other classes require separate trials; never pass the full law from one.
    let law = laws[1].ok_or("liu_missing_sampler")?;
    for (r, observed) in counts.iter().enumerate().skip(c * p).take(p) {
        let n: u64 = observed.iter().sum();
        if n < super::MIN_SAMPLES as u64 {
            return Err("liu_insufficient_class_row");
        }
        for (a, count) in observed.iter().enumerate() {
            let mass = law.counts[r * p + a];
            if mass == 0 && *count != 0
                || (*count as f64 / n as f64 - mass as f64 / law.denominator as f64).abs() > 0.10
            {
                return Err("liu_sample_support_or_frequency");
            }
        }
    }
    let n: u64 = inputs[c].iter().sum();
    let (mut left, mut right, mut w1) = (0u64, 0u64, 0.0);
    for z in 0..p - 1 {
        left += inputs[c][z];
        right += outputs[c][z];
        w1 += left.abs_diff(right) as f64 / n as f64 / (p - 1) as f64;
    }
    if w1 > f64::from(s.distortion_microunits) / 1_000_000.0 {
        return Err("liu_empirical_wasserstein_limit");
    }
    Ok(w1)
}
