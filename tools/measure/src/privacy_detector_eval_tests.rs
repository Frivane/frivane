use super::*;
use crate::privacy_study::packet_rows::TrialStats;
use serde_json::json;

fn spec(metric: &str) -> FrozenFeatureSpec {
    serde_json::from_value(json!({"version":1,"burst_gap_us":1000,
        "axes":[{"metric":metric,"upper_exclusive_edges":[100]}]}))
    .unwrap()
}

fn detector(spec: FrozenFeatureSpec, training: Vec<TrialRecord>) -> FrozenDetector {
    FrozenDetector {
        version: 1,
        feature_spec_sha256: feature_spec_sha256(&spec).unwrap(),
        feature_spec: spec,
        bins_frozen_unix_ms: 200,
        tau: 1.0,
        tie_label: 0,
        training,
    }
}

fn row(label: u8, bytes: u64, outcome: u64, kind: &str, n: u64, start: u64) -> TrialRecord {
    TrialRecord {
        label,
        outcome,
        stats: TrialStats {
            selected_wire_frame_bytes: bytes,
            ..TrialStats::default()
        },
        unit: Unit {
            session_id: format!("{kind}-session-{n}"),
            trial_id: format!("{kind}-trial-{n}"),
            network_id: format!("{kind}-network-{n}"),
            time_holdout_id: format!("{kind}-holdout-{n}"),
            capture_sha256: format!("{:064x}", if kind == "train" { n + 1 } else { 0x1000 + n }),
            capture_started_unix_ms: start,
            capture_finished_unix_ms: start + 5,
            flow_id: format!("{kind}-flow-{n}"),
        },
    }
}

fn class_rows(label: u8, bytes: &[u64], kind: &str, start: u64, offset: u64) -> Vec<TrialRecord> {
    bytes
        .iter()
        .enumerate()
        .map(|(index, bytes)| row(label, *bytes, 1, kind, offset + index as u64, start))
        .collect()
}

pub(crate) fn matched_detector() -> (FrozenDetector, Vec<TrialRecord>) {
    let mut training = class_rows(0, &[40, 40, 40, 140], "train", 100, 0);
    training.extend(class_rows(1, &[40, 140, 140, 140], "train", 100, 4));
    let mut evaluation = class_rows(0, &[40, 40, 40, 140], "eval", 300, 0);
    evaluation.extend(class_rows(1, &[40, 140, 140, 140], "eval", 300, 4));
    (detector(spec("total_bytes"), training), evaluation)
}

#[test]
fn held_out_likelihood_ratio_reports_separate_fpr_fnr_and_plugin_reference() {
    let (detector, trials) = matched_detector();
    let report = evaluate(&detector, &trials).unwrap();
    assert_eq!(report.false_positives, 1);
    assert_eq!(report.false_negatives, 1);
    assert_eq!(report.empirical_false_positive_rate, Some(0.25));
    assert_eq!(report.empirical_false_negative_rate, Some(0.25));
    assert_eq!(
        report.empirical_false_positive_rate_status,
        "known_empirical_value"
    );
    assert_eq!(report.observations_by_hypothesis, [4, 4]);
    assert_eq!(
        report.binary_hypothesis.empirical_total_variation,
        Some(0.5)
    );
    let kl = report.binary_hypothesis.kl_h0_to_h1.empirical_nats.unwrap();
    assert!((kl - 0.5 * 3.0_f64.ln()).abs() < 1e-12);
    assert_eq!(report.plugin_minimum_sum_error_reference, Some(0.5));
    assert!(!report.plugin_error_is_detector_error);
    for value in [
        report.population_false_positive_rate,
        report.population_false_negative_rate,
        report.population_total_variation,
        report.population_kl,
    ] {
        assert_eq!(value, "unknown");
    }
    assert!(!report.population_distance_established);
    assert!(!report.statistical_independence_proven);
    assert!(!report.whole_flow_privacy_guarantee);
    assert!(!report.awgn_or_square_root_guarantee);
    assert!(!report.real_network_claim);
    assert!(!report.decision_rule_refit_on_evaluation);
    assert!(report.held_out_detector_evaluated);
    assert!(!report.thresholds_adjusted_to_result);
    assert!(!report.binary_hypothesis.population_distance_established);
}

#[test]
fn inverted_holdout_does_not_inherit_the_plugin_error() {
    let mut training = class_rows(0, &[40, 40], "train", 100, 0);
    training.extend(class_rows(1, &[140, 140], "train", 100, 2));
    let mut evaluation = class_rows(0, &[140, 140], "eval", 300, 0);
    evaluation.extend(class_rows(1, &[40, 40], "eval", 300, 2));
    let report = evaluate(&detector(spec("total_bytes"), training), &evaluation).unwrap();
    assert_eq!(report.empirical_false_positive_rate, Some(1.0));
    assert_eq!(report.empirical_false_negative_rate, Some(1.0));
    assert_eq!(
        report.binary_hypothesis.empirical_total_variation,
        Some(1.0)
    );
    assert_eq!(report.plugin_minimum_sum_error_reference, Some(0.0));
    assert!(report
        .binary_hypothesis
        .kl_h0_to_h1
        .empirical_nats
        .is_none());
    assert_eq!(report.population_kl, "unknown");
}

#[test]
fn same_bin_holdout_keeps_the_training_rule() {
    let mut training = class_rows(0, &[40, 40], "train", 100, 0);
    training.extend(class_rows(1, &[140, 140], "train", 100, 2));
    let mut evaluation = class_rows(0, &[140, 140, 140, 140], "eval", 300, 0);
    evaluation.extend(class_rows(1, &[140, 140, 140, 140], "eval", 300, 4));
    let report = evaluate(&detector(spec("total_bytes"), training), &evaluation).unwrap();
    assert_eq!(report.empirical_false_positive_rate, Some(1.0));
    assert_eq!(report.empirical_false_negative_rate, Some(0.0));
    assert_eq!(
        report.binary_hypothesis.empirical_total_variation,
        Some(0.0)
    );
    assert_eq!(report.plugin_minimum_sum_error_reference, Some(1.0));
}

#[test]
fn evaluation_that_reuses_training_identity_is_refused() {
    let (detector, mut trials) = matched_detector();
    trials[0].unit = detector.training[0].unit.clone();
    assert!(matches!(
        evaluate(&detector, &trials),
        Err(EvalError::Separation(_))
    ));
    let mut early = matched_detector().1;
    early[0].unit.capture_started_unix_ms = 200;
    early[0].unit.capture_finished_unix_ms = 205;
    assert!(matches!(
        evaluate(&detector, &early),
        Err(EvalError::Separation(_))
    ));
    let mut bad = detector.clone();
    bad.feature_spec_sha256.replace_range(0..1, "0");
    if bad.feature_spec_sha256 == detector.feature_spec_sha256 {
        bad.feature_spec_sha256.replace_range(0..1, "1");
    }
    assert!(matches!(
        evaluate(&bad, &trials),
        Err(EvalError::Invalid(_))
    ));
    bad = detector.clone();
    bad.tau = 0.0;
    assert!(matches!(
        evaluate(&bad, &trials),
        Err(EvalError::Invalid(_))
    ));
}

#[test]
fn failed_outcome_stays_in_the_held_out_denominator() {
    let mut training = vec![
        row(0, 0, 1, "train", 0, 100),
        row(0, 0, 1, "train", 1, 100),
        row(1, 0, 2, "train", 2, 100),
        row(1, 0, 2, "train", 3, 100),
    ];
    training
        .iter_mut()
        .for_each(|trial| trial.stats.selected_wire_frame_bytes = 10);
    let evaluation = vec![
        row(0, 10, 1, "eval", 0, 300),
        row(0, 10, 2, "eval", 1, 300),
        row(1, 10, 2, "eval", 2, 300),
        row(1, 10, 1, "eval", 3, 300),
    ];
    let outcome = serde_json::from_value(json!({"version":1,"burst_gap_us":1000,
        "axes":[{"metric":"outcome","upper_exclusive_edges":[2]}]}))
    .unwrap();
    let report = evaluate(&detector(outcome, training), &evaluation).unwrap();
    assert_eq!(report.observations_by_hypothesis, [2, 2]);
    assert_eq!(report.false_positives, 1);
    assert_eq!(report.false_negatives, 1);
    assert_eq!(report.empirical_false_positive_rate, Some(0.5));
    assert_eq!(report.empirical_false_negative_rate, Some(0.5));
}

#[test]
fn fewer_than_two_holdout_observations_leave_tv_and_kl_unknown() {
    let (detector, mut trials) = matched_detector();
    trials.truncate(2);
    trials[1].label = 1;
    let report = evaluate(&detector, &trials).unwrap();
    assert_eq!(report.observations_by_hypothesis, [1, 1]);
    assert_eq!(
        report.empirical_false_positive_rate_status,
        "known_empirical_value"
    );
    assert!(report.empirical_false_positive_rate.is_some());
    assert!(report.binary_hypothesis.empirical_total_variation.is_none());
    assert!(report.plugin_minimum_sum_error_reference.is_none());
    assert!(report
        .binary_hypothesis
        .kl_h0_to_h1
        .empirical_nats
        .is_none());
    assert_eq!(report.population_total_variation, "unknown");
}

#[test]
fn equal_training_ratio_uses_the_frozen_tie_label() {
    let mut training = class_rows(0, &[40, 40, 140, 140], "train", 100, 0);
    training.extend(class_rows(1, &[40, 40, 140, 140], "train", 100, 4));
    let mut evaluation = class_rows(0, &[40, 40], "eval", 300, 0);
    evaluation.extend(class_rows(1, &[40, 40], "eval", 300, 2));
    let report = evaluate(&detector(spec("total_bytes"), training), &evaluation).unwrap();
    assert_eq!(report.tie_label, 0);
    assert_eq!(report.empirical_false_positive_rate, Some(0.0));
    assert_eq!(report.empirical_false_negative_rate, Some(1.0));
}
