use aegis_core::research_export::{Event, Outcome, ResearchWork};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const REQUIREMENTS: &[&str] = &[
    "independently_bound_installed_peers_profiles_and_export_bytes",
    "complete_trial_population_including_budget_fuel_clock_and_io_refusals",
    "reservation_to_both_directions_session_epoch_and_retry_correspondence",
    "single_process_scope_monotone_irrevocable_reservations_without_reset_or_refund",
    "frozen_full_support_gaussian_tail_and_refusal_reference_before_capture",
    "frozen_sample_units_power_precision_error_and_equivalence_limits",
    "preregistered_plan_bytes_match_profile_direction_and_trial_population",
    "family_error_composed_over_all_trials_and_directions",
    "independent_scheduler_fixed_slots_eof_tail_and_terminal_lifecycle",
    "finite_operational_scope_only_no_whole_flow_dp_certificate",
];
const REMAINING_GAP: &str =
    "independent_population_scope_limit_and_numerical_reference_custody_missing";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TailPlan {
    /// Bins (-infinity,c[0]], (c[0],c[1]], ..., (c[last],+infinity).
    /// No draw, including an extreme tail, is dropped or winsorized.
    cutoffs: Vec<i64>,
    min_samples: usize,
    family_error: f64,
    max_half_width: f64,
    max_deviation: f64,
}

#[derive(serde::Serialize)]
pub(super) struct Evidence {
    pub lifecycle: Option<super::shaping_lifecycle::Evidence>,
    pub missing_lifecycle: Option<&'static str>,
    pub streams: usize,
    pub slots: usize,
    pub draws: usize,
    pub sampler_refusals: usize,
    pub noise_counts: BTreeMap<i64, usize>,
    pub tails: Option<TailEvidence>,
    pub missing_law: Option<&'static str>,
    pub missing_joint_refusal_reference: &'static str,
    pub requirements: &'static [&'static str],
    pub remaining_gap: &'static str,
}

#[derive(serde::Serialize)]
pub(super) struct TailEvidence {
    pub counts: Vec<usize>,
    pub reference: Vec<f64>,
    pub simultaneous_half_width: f64,
    /// Bound for omitted Gaussian series mass, not a floating-point certificate.
    pub reference_truncation_bound: f64,
}

pub(super) fn check(settings: &Value, data: &Value) -> Result<(), &'static str> {
    evidence(settings, data).map(|_| ())
}

pub(super) fn evidence(settings: &Value, data: &Value) -> Result<Evidence, &'static str> {
    let p: aegis_core::traffic_privacy::netshaper::NetShaperConfig = super::decode(settings)?;
    let validated = aegis_core::traffic_privacy::netshaper::NetShaperProfile::try_from(p.clone())
        .map_err(|_| "net_shaper_profile")?;
    let epochs = p.epoch_stream.as_ref().map_or(1, |p| p.epochs);
    let raw = super::export_input::raw_with_metadata(data, "tail_plan")?;
    let tail_plan: Option<TailPlan> = super::decode(data.get("tail_plan").unwrap_or(&Value::Null))?;
    let mut streams = super::raw_export::streams(&raw, ResearchWork::NetShaper)?;
    let lifecycle =
        super::shaping_lifecycle::extract(&mut streams, validated.descriptor_sha256(), Some(&p))?;
    let mut samples = 0usize;
    let (mut completed_slots, mut sampler_refusals) = (0, 0);
    let mut noise_counts = BTreeMap::new();
    let (mut sum, mut second) = (0f64, 0f64);
    for rows in streams.values() {
        let Some(Event::Begin {
            slots,
            epochs: actual_epochs,
            queue_cap,
            release_cap,
        }) = rows.first().map(|r| &r.event)
        else {
            return Err("net_shaper_budget_or_retry_custody_requires_full_adapter");
        };
        if *slots != p.slots
            || *actual_epochs != epochs
            || *queue_cap != p.queue_cap
            || *release_cap != p.release_cap
        {
            return Err("net_shaper_profile");
        }
        let (mut ordinal, mut pending, mut eof) = (0u32, 0usize, false);
        let (mut charged, mut draw, mut arrivals, mut read_eof) = (false, None, 0usize, false);
        let mut refused = false;
        let mut failed = false;
        for row in &rows[1..] {
            if failed
                && !matches!(
                    row.event,
                    Event::LifecycleEnd {
                        outcome: Outcome::Incomplete
                    }
                )
            {
                return Err("net_shaper_post_failure_event");
            }
            match &row.event {
                Event::Charge {
                    epoch,
                    slot,
                    charged_n,
                    charged_d,
                } if ordinal < p.slots * epochs
                    && *epoch == ordinal / p.slots
                    && *slot == ordinal % p.slots
                    && !charged
                    && !refused =>
                {
                    if super::raw_export::rational(charged_n)?
                        != u128::from(ordinal + 1) * (p.queue_cap as u128).pow(2)
                        || super::raw_export::rational(charged_d)?
                            != 2 * u128::from(p.sigma_bytes).pow(2)
                    {
                        return Err("net_shaper_pre_sampling_charge");
                    }
                    charged = true;
                }
                Event::Sample {
                    epoch,
                    slot,
                    noise: Some(noise),
                    service: None,
                    fuel_used,
                    outcome: Outcome::Complete,
                } if *epoch == ordinal / p.slots
                    && *slot == ordinal % p.slots
                    && charged
                    && !refused
                    && draw.is_none()
                    && (1..=65_536).contains(fuel_used) =>
                {
                    draw = Some(*noise);
                    samples += 1;
                    *noise_counts.entry(*noise).or_default() += 1;
                    let z = *noise as f64 / f64::from(p.sigma_bytes);
                    sum += z;
                    second += z * z;
                }
                Event::Input {
                    epoch,
                    slot,
                    bytes,
                    pending: next,
                    source_eof,
                } if *epoch == ordinal / p.slots
                    && *slot == ordinal % p.slots
                    && draw.is_some()
                    && !eof
                    && !read_eof =>
                {
                    arrivals = arrivals
                        .checked_add(*bytes)
                        .ok_or("net_shaper_input_overflow")?;
                    if pending.checked_add(arrivals) != Some(*next)
                        || *next > p.queue_cap
                        || *source_eof != (*bytes == 0)
                    {
                        return Err("net_shaper_input_custody");
                    }
                    read_eof = *source_eof;
                }
                Event::Slot {
                    epoch,
                    slot,
                    before,
                    arrival,
                    query,
                    noise: Some(noise),
                    release,
                    real,
                    padding,
                    pending: next,
                    source_eof,
                    charged_n,
                    charged_d,
                } => {
                    if !charged
                        || draw.take() != Some(*noise)
                        || *arrival != arrivals
                        || *source_eof != (eof || read_eof)
                    {
                        return Err("net_shaper_sample_input_custody");
                    }
                    let expected = (*query as i128 + i128::from(*noise))
                        .clamp(0, p.release_cap as i128)
                        as usize;
                    if ordinal >= p.slots * epochs
                        || *epoch != ordinal / p.slots
                        || *slot != ordinal % p.slots
                        || *before != pending
                        || before.checked_add(*arrival) != Some(*query)
                        || *query > p.queue_cap
                        || (eof && (*arrival != 0 || !source_eof))
                        || *release != expected
                        || *real != (*query).min(*release)
                        || release.checked_sub(*real) != Some(*padding)
                        || query.checked_sub(*real) != Some(*next)
                    {
                        return Err("net_shaper_fifo_slot");
                    }
                    ordinal += 1;
                    completed_slots += 1;
                    let n = super::raw_export::rational(charged_n)?;
                    let d = super::raw_export::rational(charged_d)?;
                    // The actual accountant is cumulative across all epochs.
                    if n != u128::from(ordinal) * (p.queue_cap as u128).pow(2)
                        || d != 2 * u128::from(p.sigma_bytes).pow(2)
                    {
                        return Err("net_shaper_exact_charge");
                    }
                    pending = *next;
                    eof = *source_eof;
                    charged = false;
                    arrivals = 0;
                    read_eof = false;
                }
                Event::End {
                    outcome,
                    source_eof,
                    pending: actual_pending,
                } if ordinal == p.slots * epochs
                    && *actual_pending == pending
                    && *source_eof == eof
                    && *outcome
                        == if eof && pending == 0 {
                            Outcome::Complete
                        } else {
                            Outcome::Incomplete
                        }
                    && !charged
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
                } if ordinal < p.slots * epochs
                    && *epoch == ordinal / p.slots
                    && *slot == ordinal % p.slots
                    && charged
                    && draw.is_none()
                    && !refused
                    && *fuel_used <= 65_536 =>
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
                _ => return Err("net_shaper_incomplete_or_foreign_event"),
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
            return Err("net_shaper_missing_terminal");
        }
    }
    if samples < super::MIN_SAMPLES && lifecycle.is_none() {
        return Err("insufficient_samples");
    }
    // Same bounded V1 moments, NOT goodness-of-fit or an operational DP claim.
    // Short failed populations retain lifecycle evidence but no law evidence.
    if samples >= super::MIN_SAMPLES
        && ((sum / samples as f64).abs() > 0.5 || !(0.5..=1.5).contains(&(second / samples as f64)))
    {
        return Err("net_shaper_noise_moments");
    }
    let tails = tail_plan
        .as_ref()
        .map(|plan| plan.verify(&noise_counts, p.sigma_bytes))
        .transpose()?;
    let missing_law = if samples < super::MIN_SAMPLES {
        Some("insufficient_draw_population")
    } else {
        tails.is_none().then_some("full_support_tail_plan_missing")
    };
    Ok(Evidence {
        missing_lifecycle: lifecycle
            .is_none()
            .then_some("reservation_session_retry_failed_lifecycle_missing"),
        lifecycle,
        streams: streams.len(),
        slots: completed_slots,
        draws: samples,
        sampler_refusals,
        noise_counts,
        tails,
        missing_law,
        missing_joint_refusal_reference:
            "preregistered_joint_sampler_clock_io_and_terminal_reference_required",
        requirements: REQUIREMENTS,
        remaining_gap: REMAINING_GAP,
    })
}

impl TailPlan {
    fn verify(
        &self,
        noise: &BTreeMap<i64, usize>,
        sigma: u32,
    ) -> Result<TailEvidence, &'static str> {
        if self.cutoffs.len() < 3
            || self.cutoffs.len() > 128
            || self.cutoffs.windows(2).any(|v| v[0] >= v[1])
            || self.cutoffs[0] >= 0
            || *self.cutoffs.last().unwrap_or(&0) <= 0
            || !self.cutoffs.contains(&0)
            || !(1..=super::MAX_SAMPLES).contains(&self.min_samples)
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
            return Err("net_shaper_tail_plan");
        }
        let n: usize = noise.values().sum();
        if n < self.min_samples {
            return Err("net_shaper_insufficient_tail_population");
        }
        let mut counts = vec![0; self.cutoffs.len() + 1];
        for (&draw, &count) in noise {
            counts[self.cutoffs.partition_point(|&cutoff| cutoff < draw)] += count;
        }
        // A bounded numerical diagnostic of the unbounded reference law. The
        // analytic remainder is retained in every comparison, never silently
        // renormalized away as if the Gaussian had finite support. This is not a
        // certified floating-point reference or a success-conditioned DP law.
        let limit = u64::from(sigma) * 12;
        if limit == 0 || limit > 1_000_000 {
            return Err("net_shaper_tail_reference_precision_capacity");
        }
        let mut reference = vec![0.0; counts.len()];
        let variance = f64::from(sigma).powi(2);
        let mut normalizer = 0.0;
        for k in -(limit as i64)..=limit as i64 {
            let mass = (-(k as f64).powi(2) / (2.0 * variance)).exp();
            reference[self.cutoffs.partition_point(|&cutoff| cutoff < k)] += mass;
            normalizer += mass;
        }
        let remainder =
            2.0 * variance / limit as f64 * (-(limit as f64).powi(2) / (2.0 * variance)).exp();
        let truncation_bound = 2.0 * remainder / normalizer;
        for p in &mut reference {
            *p /= normalizer;
        }
        // Union over all possible n as well, so data-dependent completed counts
        // do not silently invoke a fixed-N confidence interval.
        let comparisons = 2.0 * counts.len() as f64 * super::MAX_SAMPLES as f64;
        let half_width = ((comparisons / self.family_error).ln() / (2.0 * n as f64)).sqrt();
        if half_width > self.max_half_width {
            return Err("net_shaper_tail_precision");
        }
        for (count, p) in counts.iter().zip(&reference) {
            if (*count as f64 / n as f64 - p).abs() + half_width + truncation_bound
                > self.max_deviation
            {
                return Err("net_shaper_tail_law");
            }
        }
        Ok(TailEvidence {
            counts,
            reference,
            simultaneous_half_width: half_width,
            reference_truncation_bound: truncation_bound,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> TailPlan {
        TailPlan {
            cutoffs: vec![-16, -8, 0, 8, 16],
            min_samples: 10_000,
            family_error: 0.05,
            max_half_width: 0.04,
            max_deviation: 0.07,
        }
    }

    fn gaussian_counts() -> BTreeMap<i64, usize> {
        let normalizer: f64 = (-96..=96)
            .map(|k| (-(k as f64).powi(2) / 128.0).exp())
            .sum();
        (-96..=96)
            .map(|k| {
                (
                    k,
                    ((-(k as f64).powi(2) / 128.0).exp() / normalizer * 20_000.0).round() as usize,
                )
            })
            .collect()
    }

    #[test]
    fn full_support_bins_include_both_tails_and_reject_moment_substitution() {
        let counts = gaussian_counts();
        let proof = plan().verify(&counts, 8).unwrap();
        assert_eq!(
            proof.counts.iter().sum::<usize>(),
            counts.values().sum::<usize>()
        );
        assert!(proof.counts[0] > 0 && *proof.counts.last().unwrap() > 0);
        assert!((proof.reference.iter().sum::<f64>() - 1.0).abs() < 1e-12);
        assert!(proof.reference_truncation_bound > 0.0);
        // Exactly mean zero / normalized second moment one: still not Gaussian.
        let two_point = BTreeMap::from([(-8, 10_000), (8, 10_000)]);
        assert_eq!(
            plan().verify(&two_point, 8).err(),
            Some("net_shaper_tail_law")
        );
        let extreme = BTreeMap::from([(i64::MIN, 10_000), (i64::MAX, 10_000)]);
        assert_eq!(
            plan().verify(&extreme, 8).err(),
            Some("net_shaper_tail_law")
        );
    }

    #[test]
    fn tail_plan_requires_precision_population_and_nontruncated_reference() {
        let counts = gaussian_counts();
        for mutation in 0..6 {
            let mut bad = plan();
            match mutation {
                0 => bad.cutoffs = vec![0, 8, 16],
                1 => bad.cutoffs = vec![-16, 0, 0, 16],
                2 => bad.family_error = f64::NAN,
                3 => bad.min_samples = 65_536,
                4 => bad.max_half_width = 0.001,
                _ => bad.max_deviation = f64::INFINITY,
            }
            assert!(bad.verify(&counts, 8).is_err(), "mutation {mutation}");
        }
        assert_eq!(
            plan().verify(&counts, 1_048_576).err(),
            Some("net_shaper_tail_reference_precision_capacity")
        );
        // No finite fuel-success sample can attest the missing refusal/session
        // population. The common gate must satisfy these independently.
        assert!(REQUIREMENTS
            .contains(&"reservation_to_both_directions_session_epoch_and_retry_correspondence"));
        assert!(
            REQUIREMENTS.contains(&"finite_operational_scope_only_no_whole_flow_dp_certificate")
        );
    }
}
