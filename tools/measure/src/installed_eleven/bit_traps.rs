use aegis_core::research_export::{Event, Outcome, ResearchWork};
use serde_json::Value;

pub(super) const REQUIREMENTS: &[&str] = &[
    "independently_bound_installed_peers_profiles_and_export_bytes",
    "complete_trial_population_including_overflow_refusal_and_cancellation",
    "independent_stream_to_peer_session_direction_and_epoch_lifecycle",
    "frozen_predictable_arrival_history_strata_and_reference_before_capture",
    "frozen_sample_units_power_precision_error_and_equivalence_limits",
    "preregistered_plan_bytes_match_profile_direction_and_trial_population",
    "family_error_composed_over_all_trials_and_directions",
    "observed_fixed_slots_eof_tail_and_public_termination_including_failures",
];

/// A finite, explicitly declared conditional scope. Labels use only information
/// available BEFORE a draw; current-slot arrivals are affected by the service
/// draw's read window and cannot be treated as exogenous labels.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConditionalPlan {
    strata: Vec<Stratum>,
    min_samples_per_stratum: usize,
    family_error: f64,
    max_half_width: f64,
    max_deviation: f64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stratum {
    pending_min: usize,
    pending_max: usize,
    prior_arrival_min: usize,
    prior_arrival_max: usize,
    previous_service: Option<usize>,
}

#[derive(serde::Serialize)]
pub(super) struct Evidence {
    pub lifecycle: Option<super::shaping_lifecycle::Evidence>,
    pub missing_lifecycle: Option<&'static str>,
    pub streams: usize,
    pub slots: usize,
    pub draws: usize,
    pub sampler_refusals: usize,
    pub service_counts: Vec<usize>,
    pub conditional: Option<ConditionalEvidence>,
    pub missing_law: Option<&'static str>,
    pub missing_joint_refusal_reference: &'static str,
    pub requirements: &'static [&'static str],
    pub remaining_gap: &'static str,
}

#[derive(serde::Serialize)]
pub(super) struct ConditionalEvidence {
    pub counts: Vec<Vec<usize>>,
    pub simultaneous_half_widths: Vec<f64>,
}

/// Finite recurrence only. Conditional-law precision/preregistration and
/// installed custody remain a separate refusing gate in the parent.
pub(super) fn check(settings: &Value, data: &Value) -> Result<(), &'static str> {
    evidence(settings, data).map(|_| ())
}

pub(super) fn evidence(settings: &Value, data: &Value) -> Result<Evidence, &'static str> {
    let profile: aegis_core::traffic_privacy::bittraps::BitTrapsSettings = super::decode(settings)?;
    let validated =
        aegis_core::traffic_privacy::bittraps::BitTrapsConfig::try_from(profile.clone())
            .map_err(|_| "bit_traps_profile")?;
    let epochs = profile.epoch_stream.as_ref().map_or(1, |p| p.epochs);
    let raw = super::export_input::raw_with_metadata(data, "conditional_plan")?;
    let conditional_plan: Option<ConditionalPlan> =
        super::decode(data.get("conditional_plan").unwrap_or(&Value::Null))?;
    let mut streams = super::raw_export::streams(&raw, ResearchWork::BitTraps)?;
    let lifecycle =
        super::shaping_lifecycle::extract(&mut streams, validated.descriptor_sha256(), None)?;
    if let Some(plan) = &conditional_plan {
        plan.validate(&profile)?;
    }
    let mut conditional_counts = conditional_plan
        .as_ref()
        .map(|plan| vec![vec![0usize; profile.service.len()]; plan.strata.len()]);
    let mut samples = 0;
    let (mut completed_slots, mut sampler_refusals) = (0, 0);
    let mut counts = vec![0usize; profile.service.len()];
    for rows in streams.values() {
        let Some(Event::Begin {
            slots,
            epochs: actual_epochs,
            queue_cap,
            release_cap,
        }) = rows.first().map(|r| &r.event)
        else {
            return Err("bit_traps_missing_begin");
        };
        if *slots != profile.slots
            || *actual_epochs != epochs
            || *queue_cap != profile.queue_cap
            || Some(*release_cap) != profile.service.last().map(|s| s.0)
        {
            return Err("bit_traps_profile");
        }
        let mut pending = 0usize;
        let mut eof = false;
        let mut ordinal = 0;
        let mut draw = None;
        let mut arrivals = 0usize;
        let mut read_eof = false;
        let mut refused = false;
        let mut failed = false;
        let (mut prior_arrival, mut previous_service) = (0, None);
        for row in &rows[1..] {
            if failed
                && !matches!(
                    row.event,
                    Event::LifecycleEnd {
                        outcome: Outcome::Incomplete
                    }
                )
            {
                return Err("bit_traps_post_failure_event");
            }
            match &row.event {
                Event::Sample {
                    epoch,
                    slot,
                    noise: None,
                    service: Some(service),
                    fuel_used,
                    outcome: Outcome::Complete,
                } if ordinal < profile.slots * epochs
                    && *epoch == ordinal / profile.slots
                    && *slot == ordinal % profile.slots
                    && draw.is_none()
                    && !refused
                    && (1..=128).contains(fuel_used) =>
                {
                    if let (Some(plan), Some(counts)) = (&conditional_plan, &mut conditional_counts)
                    {
                        let stratum = plan
                            .strata
                            .iter()
                            .position(|s| {
                                (s.pending_min..=s.pending_max).contains(&pending)
                                    && (s.prior_arrival_min..=s.prior_arrival_max)
                                        .contains(&prior_arrival)
                                    && s.previous_service == previous_service
                            })
                            .ok_or("bit_traps_unregistered_history_stratum")?;
                        let cell = profile
                            .service
                            .iter()
                            .position(|s| s.0 == *service)
                            .ok_or("bit_traps_service_support")?;
                        counts[stratum][cell] += 1;
                    }
                    draw = Some(*service);
                    let cell = profile
                        .service
                        .iter()
                        .position(|s| s.0 == *service)
                        .ok_or("bit_traps_service_support")?;
                    counts[cell] += 1;
                    samples += 1;
                }
                Event::Input {
                    epoch,
                    slot,
                    bytes,
                    pending: next,
                    source_eof,
                } if *epoch == ordinal / profile.slots
                    && *slot == ordinal % profile.slots
                    && draw.is_some()
                    && !read_eof
                    && !eof =>
                {
                    arrivals = arrivals
                        .checked_add(*bytes)
                        .ok_or("bit_traps_input_overflow")?;
                    if pending.checked_add(arrivals) != Some(*next)
                        || *next > profile.queue_cap
                        || *source_eof != (*bytes == 0)
                    {
                        return Err("bit_traps_input_custody");
                    }
                    read_eof = *source_eof;
                }
                Event::Slot {
                    epoch,
                    slot,
                    before,
                    arrival,
                    query,
                    noise,
                    release,
                    real,
                    padding,
                    pending: next,
                    source_eof,
                    charged_n,
                    charged_d,
                } => {
                    if draw.take() != Some(*release)
                        || *arrival != arrivals
                        || *source_eof != (eof || read_eof)
                    {
                        return Err("bit_traps_sample_input_custody");
                    }
                    if ordinal >= profile.slots * epochs
                        || *epoch != ordinal / profile.slots
                        || *slot != ordinal % profile.slots
                        || *before != pending
                        || before.checked_add(*arrival) != Some(*query)
                        || *query > profile.queue_cap
                        || (eof && (*arrival != 0 || !source_eof))
                        || noise.is_some()
                        || charged_n != "0"
                        || charged_d != "1"
                        || *real != (*query).min(*release)
                        || release.checked_sub(*real) != Some(*padding)
                        || query.checked_sub(*real) != Some(*next)
                    {
                        return Err("bit_traps_fifo_slot");
                    }
                    ordinal += 1;
                    completed_slots += 1;
                    pending = *next;
                    eof = *source_eof;
                    prior_arrival = arrivals;
                    previous_service = Some(*release);
                    arrivals = 0;
                    read_eof = false;
                }
                Event::End {
                    outcome,
                    source_eof,
                    pending: actual_pending,
                } if ordinal == profile.slots * epochs
                    && *actual_pending == pending
                    && *source_eof == eof
                    && *outcome
                        == if eof && pending == 0 {
                            Outcome::Complete
                        } else {
                            Outcome::Incomplete
                        }
                    && draw.is_none()
                    && arrivals == 0
                    && !read_eof => {}
                Event::Sample {
                    epoch,
                    slot,
                    noise: None,
                    service: None,
                    fuel_used,
                    outcome: Outcome::Incomplete,
                } if ordinal < profile.slots * epochs
                    && *epoch == ordinal / profile.slots
                    && *slot == ordinal % profile.slots
                    && draw.is_none()
                    && !refused
                    && *fuel_used <= 128 =>
                {
                    refused = true;
                    sampler_refusals += 1;
                }
                Event::Failure { .. } => {
                    failed = true;
                }
                Event::LifecycleEnd {
                    outcome: Outcome::Incomplete,
                } if failed => {}
                Event::Aborted => {}
                _ => return Err("bit_traps_incomplete_or_foreign_event"),
            }
        }
        if !matches!(
            rows.last().map(|r| &r.event),
            Some(
                Event::End { .. }
                    | Event::Aborted
                    | Event::LifecycleEnd {
                        outcome: Outcome::Incomplete
                    }
            )
        ) {
            return Err("bit_traps_missing_terminal");
        }
    }
    if samples < super::MIN_SAMPLES && lifecycle.is_none() {
        return Err("insufficient_samples");
    }
    let weight: u64 = profile.service.iter().map(|s| u64::from(s.1)).sum();
    // A short failed/cancelled population can prove lifecycle structure, not a
    // service law. Keep the diagnostic floor and expose missing_law below.
    for (count, (_, w)) in counts.iter().zip(&profile.service) {
        if samples >= super::MIN_SAMPLES
            && (*count as f64 / samples as f64 - f64::from(*w) / weight as f64).abs() > 0.10
        {
            return Err("bit_traps_service_frequency");
        }
    }
    let conditional = match (&conditional_plan, conditional_counts) {
        (Some(plan), Some(counts)) => Some(plan.verify(counts, &profile)?),
        _ => None,
    };
    let missing_law = if samples < super::MIN_SAMPLES {
        Some("insufficient_draw_population")
    } else {
        conditional
            .is_none()
            .then_some("conditional_service_plan_missing")
    };
    Ok(Evidence {
        missing_lifecycle: lifecycle
            .is_none()
            .then_some("peer_session_retry_failed_lifecycle_missing"),
        lifecycle,
        streams: streams.len(),
        slots: completed_slots,
        draws: samples,
        sampler_refusals,
        service_counts: counts,
        conditional,
        missing_law,
        missing_joint_refusal_reference:
            "preregistered_joint_sampler_clock_io_and_terminal_reference_required",
        requirements: REQUIREMENTS,
        remaining_gap: "independent_installed_population_peer_and_preregistration_custody_missing",
    })
}

impl ConditionalPlan {
    fn validate(
        &self,
        profile: &aegis_core::traffic_privacy::bittraps::BitTrapsSettings,
    ) -> Result<(), &'static str> {
        if self.strata.is_empty()
            || self.strata.len() > 256
            || !(1..=super::MAX_SAMPLES).contains(&self.min_samples_per_stratum)
            || !self.family_error.is_finite()
            || !(0.0..1.0).contains(&self.family_error)
            || self.family_error == 0.0
            || !self.max_half_width.is_finite()
            || !(0.0..1.0).contains(&self.max_half_width)
            || self.max_half_width == 0.0
            || !self.max_deviation.is_finite()
            || !(0.0..1.0).contains(&self.max_deviation)
            || self.max_deviation == 0.0
        {
            return Err("bit_traps_conditional_plan");
        }
        for (i, s) in self.strata.iter().enumerate() {
            if s.pending_min > s.pending_max
                || s.pending_max > profile.queue_cap
                || s.prior_arrival_min > s.prior_arrival_max
                || s.prior_arrival_max > profile.queue_cap
                || s.previous_service
                    .is_some_and(|v| !profile.service.iter().any(|s| s.0 == v))
                || self.strata[..i].iter().any(|other| {
                    other.previous_service == s.previous_service
                        && other.pending_min <= s.pending_max
                        && s.pending_min <= other.pending_max
                        && other.prior_arrival_min <= s.prior_arrival_max
                        && s.prior_arrival_min <= other.prior_arrival_max
                })
            {
                return Err("bit_traps_ambiguous_or_invalid_strata");
            }
        }
        Ok(())
    }

    fn verify(
        &self,
        counts: Vec<Vec<usize>>,
        profile: &aegis_core::traffic_privacy::bittraps::BitTrapsSettings,
    ) -> Result<ConditionalEvidence, &'static str> {
        let weight: u64 = profile.service.iter().map(|s| u64::from(s.1)).sum();
        // Union over strata, support cells AND every possible sample count.
        // Predictable history selection can make visit counts data-dependent.
        let log = (2.0
            * self.strata.len() as f64
            * profile.service.len() as f64
            * super::MAX_SAMPLES as f64
            / self.family_error)
            .ln();
        let mut widths = Vec::new();
        for row in &counts {
            let n: usize = row.iter().sum();
            if n < self.min_samples_per_stratum {
                return Err("bit_traps_insufficient_conditional_population");
            }
            let half_width = (log / (2.0 * n as f64)).sqrt();
            if half_width > self.max_half_width {
                return Err("bit_traps_conditional_precision");
            }
            for (count, (_, w)) in row.iter().zip(&profile.service) {
                if (*count as f64 / n as f64 - f64::from(*w) / weight as f64).abs() + half_width
                    > self.max_deviation
                {
                    return Err("bit_traps_conditional_law");
                }
            }
            widths.push(half_width);
        }
        Ok(ConditionalEvidence {
            counts,
            simultaneous_half_widths: widths,
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use aegis_core::research_export::{ExportRow, SCHEMA, VERSION};
    use rand::{rngs::StdRng, Rng, SeedableRng};

    pub(in super::super) fn fixture(alternating: bool) -> (Value, Value) {
        let settings = serde_json::json!({
            "slots":64, "cadence_ms":10, "io_timeout_ms":5,
            "queue_cap":64, "service":[[8,1],[16,1]]
        });
        let mut rng = StdRng::seed_from_u64(21);
        let mut raw = String::new();
        for stream in 0..128 {
            let mut sequence = 0;
            let mut emit = |event, time| {
                raw.push_str(
                    &serde_json::to_string(&ExportRow {
                        schema: SCHEMA.into(),
                        version: VERSION,
                        work: ResearchWork::BitTraps,
                        stream,
                        sequence,
                        monotonic_ns: time,
                        event,
                    })
                    .unwrap(),
                );
                raw.push('\n');
                sequence += 1;
            };
            emit(
                Event::Begin {
                    slots: 64,
                    epochs: 1,
                    queue_cap: 64,
                    release_cap: 16,
                },
                0,
            );
            for slot in 0..64 {
                let cell = if slot == 0 || alternating {
                    (stream + u64::from(slot)) % 2
                } else {
                    rng.gen_range(0..2)
                };
                let service = if cell == 0 { 8 } else { 16 };
                let time = u64::from(slot + 1) * 10_000_000;
                emit(
                    Event::Sample {
                        epoch: 0,
                        slot,
                        noise: None,
                        service: Some(service),
                        fuel_used: 1,
                        outcome: Outcome::Complete,
                    },
                    time,
                );
                if slot == 0 {
                    emit(
                        Event::Input {
                            epoch: 0,
                            slot,
                            bytes: 0,
                            pending: 0,
                            source_eof: true,
                        },
                        time,
                    );
                }
                emit(
                    Event::Slot {
                        epoch: 0,
                        slot,
                        before: 0,
                        arrival: 0,
                        query: 0,
                        noise: None,
                        release: service,
                        real: 0,
                        padding: service,
                        pending: 0,
                        source_eof: true,
                        charged_n: "0".into(),
                        charged_d: "1".into(),
                    },
                    time,
                );
            }
            emit(
                Event::End {
                    outcome: Outcome::Complete,
                    source_eof: true,
                    pending: 0,
                },
                640_000_000,
            );
        }
        let strata: Vec<Value> = [Value::Null, 8.into(), 16.into()]
            .into_iter()
            .map(|previous| {
                serde_json::json!({
                    "pending_min":0, "pending_max":64, "prior_arrival_min":0,
                    "prior_arrival_max":64, "previous_service":previous
                })
            })
            .collect();
        (
            settings,
            serde_json::json!({"export_jsonl":raw, "conditional_plan":{
                "strata":strata, "min_samples_per_stratum":128, "family_error":0.05,
                "max_half_width":0.3, "max_deviation":0.4
            }}),
        )
    }

    #[test]
    fn conditional_law_rejects_pooled_histogram_substitution() {
        let (settings, data) = fixture(false);
        let observed = evidence(&settings, &data).unwrap();
        assert_eq!(observed.slots, 8192);
        assert_eq!(observed.conditional.unwrap().counts.len(), 3);
        let (settings, mut biased) = fixture(true);
        assert_eq!(
            evidence(&settings, &biased).err(),
            Some("bit_traps_conditional_law")
        );
        biased.as_object_mut().unwrap().remove("conditional_plan");
        // Exact same draws pass the old marginal diagnostic, not the new law.
        let diagnostic = evidence(&settings, &biased).unwrap();
        assert!(diagnostic.conditional.is_none());
        assert!(serde_json::to_value(diagnostic)
            .unwrap()
            .get("pass")
            .is_none());
    }

    #[test]
    fn conditional_law_refuses_incomplete_strata_precision_and_forged_plan() {
        let (settings, data) = fixture(false);
        for mutation in 0..5 {
            let mut bad = data.clone();
            match mutation {
                0 => bad["conditional_plan"]["family_error"] = 0.into(),
                1 => bad["conditional_plan"]["min_samples_per_stratum"] = 129.into(),
                2 => bad["conditional_plan"]["max_half_width"] = 0.001.into(),
                3 => {
                    bad["conditional_plan"]["strata"]
                        .as_array_mut()
                        .unwrap()
                        .pop();
                }
                _ => bad["conditional_plan"]["custody_verified"] = true.into(),
            }
            assert!(evidence(&settings, &bad).is_err(), "mutation {mutation}");
        }
        let mut invalid = settings;
        invalid["slots"] = 0.into();
        assert!(evidence(&invalid, &data).is_err());
    }
}
