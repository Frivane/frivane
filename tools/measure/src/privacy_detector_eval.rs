//! Held-out likelihood-ratio detector. The rule is the frozen training
//! histogram and threshold; evaluation trials are never used to refit it.
//! Empirical FPR/FNR are counts on that held-out set. Plugin TV/KL numbers are
//! references, not the detector error, and no population rate is claimed.
use crate::privacy_features::FrozenFeatureSpec;
use crate::privacy_study::packet_rows::TrialStats;
use aegis_core::traffic_privacy::binary_hypothesis::{diagnose, BinaryHypothesisDiagnostic};
use aegis_core::traffic_privacy::leakage::{Alphabet, LeakageSample};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

const MAX_ROWS: usize = 100_000;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EvalError {
    Invalid(&'static str),
    Separation(&'static str),
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) | Self::Separation(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for EvalError {}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Unit {
    pub session_id: String,
    pub trial_id: String,
    pub network_id: String,
    pub time_holdout_id: String,
    pub capture_sha256: String,
    pub capture_started_unix_ms: u64,
    pub capture_finished_unix_ms: u64,
    pub flow_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrialRecord {
    pub label: u8,
    pub outcome: u64,
    pub stats: TrialStats,
    pub unit: Unit,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FrozenDetector {
    pub version: u8,
    pub feature_spec: FrozenFeatureSpec,
    pub feature_spec_sha256: String,
    pub bins_frozen_unix_ms: u64,
    /// Predict label 1 when the training count ratio is strictly above this
    /// value, label 0 when strictly below, and `tie_label` on equality.
    pub tau: f64,
    pub tie_label: u8,
    pub training: Vec<TrialRecord>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DetectionReport {
    pub artifact_schema: &'static str,
    pub status: &'static str,
    pub decision_rule: &'static str,
    pub tau: f64,
    pub tie_label: u8,
    pub feature_bins: usize,
    pub training_observations_by_hypothesis: [usize; 2],
    pub observations_by_hypothesis: [usize; 2],
    pub false_positives: usize,
    pub false_negatives: usize,
    pub true_positives: usize,
    pub true_negatives: usize,
    pub empirical_false_positive_rate: Option<f64>,
    pub empirical_false_negative_rate: Option<f64>,
    pub empirical_false_positive_rate_status: &'static str,
    pub empirical_false_negative_rate_status: &'static str,
    pub plugin_minimum_sum_error_reference: Option<f64>,
    pub plugin_error_is_detector_error: bool,
    pub binary_hypothesis: BinaryHypothesisDiagnostic,
    pub population_false_positive_rate: &'static str,
    pub population_false_negative_rate: &'static str,
    pub population_total_variation: &'static str,
    pub population_kl: &'static str,
    pub population_distance_established: bool,
    pub statistical_independence_proven: bool,
    pub whole_flow_privacy_guarantee: bool,
    pub awgn_or_square_root_guarantee: bool,
    pub target_network_acceptance: bool,
    pub real_network_claim: bool,
    pub automatic_policy_adoption: bool,
    pub training_separation_checked: bool,
    pub decision_rule_refit_on_evaluation: bool,
    pub held_out_detector_evaluated: bool,
    pub thresholds_adjusted_to_result: bool,
    pub smoothing_applied: bool,
    pub earliest_evaluation_capture_started_unix_ms: u64,
    pub latest_training_capture_finished_unix_ms: u64,
}

pub(crate) fn feature_spec_sha256(spec: &FrozenFeatureSpec) -> Result<String, EvalError> {
    let bytes =
        serde_json::to_vec(spec).map_err(|_| EvalError::Invalid("feature spec encoding failed"))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct Indexed {
    sessions: BTreeSet<String>,
    trials: BTreeSet<String>,
    networks: BTreeSet<String>,
    holdouts: BTreeSet<String>,
    flows: BTreeSet<String>,
    pairs: BTreeSet<(String, String, String)>,
    captures: BTreeMap<String, (String, u64, u64)>,
    earliest_start: u64,
    latest_finish: u64,
}

fn index_units(
    rows: &[TrialRecord],
    training: bool,
    frozen_unix_ms: u64,
) -> Result<Indexed, EvalError> {
    if rows.is_empty() || rows.len() > MAX_ROWS {
        return Err(EvalError::Invalid(
            "expected 1..=100000 trials on one side of the holdout",
        ));
    }
    let mut indexed = Indexed {
        sessions: BTreeSet::new(),
        trials: BTreeSet::new(),
        networks: BTreeSet::new(),
        holdouts: BTreeSet::new(),
        flows: BTreeSet::new(),
        pairs: BTreeSet::new(),
        captures: BTreeMap::new(),
        earliest_start: u64::MAX,
        latest_finish: 0,
    };
    for row in rows {
        let unit = &row.unit;
        if !identifier(&unit.session_id)
            || !identifier(&unit.trial_id)
            || !identifier(&unit.network_id)
            || !identifier(&unit.time_holdout_id)
            || !identifier(&unit.flow_id)
            || !digest(&unit.capture_sha256)
            || unit.capture_started_unix_ms == 0
            || unit.capture_finished_unix_ms < unit.capture_started_unix_ms
            || row.label > 1
            || row.outcome > 3
        {
            return Err(EvalError::Invalid(
                "invalid held-out unit, label or declared outcome",
            ));
        }
        if training {
            if unit.capture_finished_unix_ms > frozen_unix_ms {
                return Err(EvalError::Separation(
                    "training captures must finish at or before the feature freeze",
                ));
            }
        } else if unit.capture_started_unix_ms <= frozen_unix_ms {
            return Err(EvalError::Separation(
                "evaluation captures must start after the feature freeze",
            ));
        }
        let pair = (
            unit.trial_id.clone(),
            unit.network_id.clone(),
            unit.time_holdout_id.clone(),
        );
        if !indexed.pairs.insert(pair) {
            return Err(EvalError::Separation(
                "duplicate trial/network/time-holdout unit",
            ));
        }
        let declaration = (
            unit.network_id.clone(),
            unit.capture_started_unix_ms,
            unit.capture_finished_unix_ms,
        );
        if let Some(prior) = indexed.captures.get(&unit.capture_sha256) {
            if prior != &declaration {
                return Err(EvalError::Separation(
                    "conflicting capture declarations for one SHA-256",
                ));
            }
        } else {
            indexed
                .captures
                .insert(unit.capture_sha256.clone(), declaration);
        }
        indexed.sessions.insert(unit.session_id.clone());
        indexed.trials.insert(unit.trial_id.clone());
        indexed.networks.insert(unit.network_id.clone());
        indexed.holdouts.insert(unit.time_holdout_id.clone());
        indexed.flows.insert(unit.flow_id.clone());
        indexed.earliest_start = indexed.earliest_start.min(unit.capture_started_unix_ms);
        indexed.latest_finish = indexed.latest_finish.max(unit.capture_finished_unix_ms);
    }
    Ok(indexed)
}

fn separated(training: &Indexed, evaluation: &Indexed) -> Result<(), EvalError> {
    let reuse = |name: &'static str, hit: bool| -> Result<(), EvalError> {
        if hit {
            Err(EvalError::Separation(name))
        } else {
            Ok(())
        }
    };
    reuse(
        "evaluation reuses a training session",
        evaluation
            .sessions
            .intersection(&training.sessions)
            .next()
            .is_some(),
    )?;
    reuse(
        "evaluation reuses a training trial",
        evaluation
            .trials
            .intersection(&training.trials)
            .next()
            .is_some(),
    )?;
    reuse(
        "evaluation reuses a training network holdout",
        evaluation
            .networks
            .intersection(&training.networks)
            .next()
            .is_some(),
    )?;
    reuse(
        "evaluation reuses a training time holdout",
        evaluation
            .holdouts
            .intersection(&training.holdouts)
            .next()
            .is_some(),
    )?;
    reuse(
        "evaluation reuses a training flow",
        evaluation
            .flows
            .intersection(&training.flows)
            .next()
            .is_some(),
    )?;
    reuse(
        "evaluation reuses a training capture",
        evaluation
            .captures
            .keys()
            .any(|sha| training.captures.contains_key(sha)),
    )?;
    Ok(())
}

fn histogram(
    spec: &FrozenFeatureSpec,
    rows: &[TrialRecord],
    bins: usize,
) -> Result<[Vec<u64>; 2], EvalError> {
    let mut counts: [Vec<u64>; 2] = std::array::from_fn(|_| vec![0; bins]);
    for row in rows {
        let feature = spec.feature(&row.stats, row.outcome);
        if feature >= bins {
            return Err(EvalError::Invalid("feature outside the frozen alphabet"));
        }
        counts[usize::from(row.label)][feature] = counts[usize::from(row.label)][feature]
            .checked_add(1)
            .ok_or(EvalError::Invalid("training count overflow"))?;
    }
    Ok(counts)
}

fn predict(h0: u64, h1: u64, tau: f64, tie_label: u8) -> u8 {
    let positive = h1 as f64;
    let threshold = tau * h0 as f64;
    if positive > threshold {
        1
    } else if positive < threshold {
        0
    } else {
        tie_label
    }
}

fn rate(errors: usize, total: usize) -> (Option<f64>, &'static str) {
    if total == 0 {
        (None, "unknown")
    } else {
        (Some(errors as f64 / total as f64), "known_empirical_value")
    }
}

/// Frozen classification counts, without the optional plugin-distance
/// diagnostic (whose legacy alphabet is limited to 256 bins).
pub(crate) struct Classification {
    bins: usize,
    training_totals: [usize; 2],
    pub observations_by_hypothesis: [usize; 2],
    false_positives: usize,
    false_negatives: usize,
    pub true_positives: usize,
    pub true_negatives: usize,
    samples: Vec<LeakageSample>,
    earliest_evaluation_start: u64,
    latest_training_finish: u64,
}

pub(crate) fn classify(
    detector: &FrozenDetector,
    trials: &[TrialRecord],
) -> Result<Classification, EvalError> {
    classify_inner(detector, trials, false)
}

/// Same frozen counts as [`classify`], but the feature spec must be the
/// baseline version-2 alphabet. Ordinary C-06 stays on version 1.
pub(crate) fn classify_baseline(
    detector: &FrozenDetector,
    trials: &[TrialRecord],
) -> Result<Classification, EvalError> {
    classify_inner(detector, trials, true)
}

fn classify_inner(
    detector: &FrozenDetector,
    trials: &[TrialRecord],
    baseline: bool,
) -> Result<Classification, EvalError> {
    if detector.version != 1 || detector.bins_frozen_unix_ms == 0 || detector.tie_label > 1 {
        return Err(EvalError::Invalid(
            "detector version, freeze time or tie label is not frozen",
        ));
    }
    if !detector.tau.is_finite() || !(0.0..=1.0e6).contains(&detector.tau) || detector.tau == 0.0 {
        return Err(EvalError::Invalid(
            "frozen likelihood threshold must be finite and in (0, 1e6]",
        ));
    }
    let bins = if baseline {
        detector.feature_spec.bins_for_baseline()
    } else {
        detector.feature_spec.bins()
    }
    .map_err(|_| EvalError::Invalid("frozen feature spec is not admissible"))?;
    if feature_spec_sha256(&detector.feature_spec)? != detector.feature_spec_sha256 {
        return Err(EvalError::Invalid(
            "feature spec SHA-256 does not match the frozen detector",
        ));
    }
    let training = index_units(&detector.training, true, detector.bins_frozen_unix_ms)?;
    let evaluation = index_units(trials, false, detector.bins_frozen_unix_ms)?;
    separated(&training, &evaluation)?;
    let trained = histogram(&detector.feature_spec, &detector.training, bins)?;
    let training_totals = [
        trained[0].iter().sum::<u64>() as usize,
        trained[1].iter().sum::<u64>() as usize,
    ];
    if training_totals.iter().any(|total| *total < 2) {
        return Err(EvalError::Invalid(
            "each training hypothesis needs at least two observations",
        ));
    }
    let mut false_positives = 0_usize;
    let mut false_negatives = 0_usize;
    let mut true_positives = 0_usize;
    let mut true_negatives = 0_usize;
    let mut samples = Vec::with_capacity(trials.len());
    for trial in trials {
        let feature = detector.feature_spec.feature(&trial.stats, trial.outcome);
        let decision = predict(
            trained[0][feature],
            trained[1][feature],
            detector.tau,
            detector.tie_label,
        );
        match (trial.label, decision) {
            (0, 1) => false_positives += 1,
            (0, 0) => true_negatives += 1,
            (1, 0) => false_negatives += 1,
            (1, 1) => true_positives += 1,
            _ => return Err(EvalError::Invalid("decision outside the two labels")),
        }
        samples.push(LeakageSample {
            label: usize::from(trial.label),
            feature,
            added_bytes: 0,
            added_delay_ms: 0.0,
        });
    }
    let observations = [
        true_negatives + false_positives,
        true_positives + false_negatives,
    ];
    Ok(Classification {
        bins,
        training_totals,
        observations_by_hypothesis: observations,
        false_positives,
        false_negatives,
        true_positives,
        true_negatives,
        samples,
        earliest_evaluation_start: evaluation.earliest_start,
        latest_training_finish: training.latest_finish,
    })
}

pub(crate) fn evaluate(
    detector: &FrozenDetector,
    trials: &[TrialRecord],
) -> Result<DetectionReport, EvalError> {
    let Classification {
        bins,
        training_totals,
        observations_by_hypothesis: observations,
        false_positives,
        false_negatives,
        true_positives,
        true_negatives,
        samples,
        earliest_evaluation_start,
        latest_training_finish,
    } = classify(detector, trials)?;
    let (fpr, fpr_status) = rate(false_positives, observations[0]);
    let (fnr, fnr_status) = rate(false_negatives, observations[1]);
    let diagnostic = diagnose(
        &samples,
        &Alphabet {
            labels: 2,
            features: bins,
        },
    )
    .map_err(|_| EvalError::Invalid("held-out binary diagnostic refused the frozen alphabet"))?;
    Ok(DetectionReport {
        artifact_schema: "aegis_privacy_detector_eval_v1",
        status: "held_out_detector_evaluated",
        decision_rule: "frozen_training_likelihood_ratio",
        tau: detector.tau,
        tie_label: detector.tie_label,
        feature_bins: bins,
        training_observations_by_hypothesis: training_totals,
        observations_by_hypothesis: observations,
        false_positives,
        false_negatives,
        true_positives,
        true_negatives,
        empirical_false_positive_rate: fpr,
        empirical_false_negative_rate: fnr,
        empirical_false_positive_rate_status: fpr_status,
        empirical_false_negative_rate_status: fnr_status,
        plugin_minimum_sum_error_reference: diagnostic.empirical_plugin_minimum_sum_error,
        plugin_error_is_detector_error: false,
        binary_hypothesis: diagnostic,
        population_false_positive_rate: "unknown",
        population_false_negative_rate: "unknown",
        population_total_variation: "unknown",
        population_kl: "unknown",
        population_distance_established: false,
        statistical_independence_proven: false,
        whole_flow_privacy_guarantee: false,
        awgn_or_square_root_guarantee: false,
        target_network_acceptance: false,
        real_network_claim: false,
        automatic_policy_adoption: false,
        training_separation_checked: true,
        decision_rule_refit_on_evaluation: false,
        held_out_detector_evaluated: true,
        thresholds_adjusted_to_result: false,
        smoothing_applied: false,
        earliest_evaluation_capture_started_unix_ms: earliest_evaluation_start,
        latest_training_capture_finished_unix_ms: latest_training_finish,
    })
}

pub(crate) fn run(
    input: &std::path::Path,
    output: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    const MAX_INPUT: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err("detector input exceeds 16 MiB".into());
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        detector: FrozenDetector,
        trials: Vec<TrialRecord>,
    }
    let input: Input = serde_json::from_slice(&bytes)?;
    let report = evaluate(&input.detector, &input.trials)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.open(output)?;
    serde_json::to_writer_pretty(&mut output, &report)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    Ok(())
}

#[cfg(test)]
#[path = "privacy_detector_eval_tests.rs"]
pub(crate) mod tests;
