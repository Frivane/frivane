//! Experimental, explicitly pinned Chrome-baseline admission. Never the default.
use crate::privacy_detector_eval::{self, FrozenDetector, TrialRecord};
use crate::privacy_features::FrozenFeatureSpec;
use crate::privacy_release_gate::{
    self as legacy, ChromeReference, PostHandshakeObservation, WireObservation,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;

/// Deliberately not the ordinary C-06 success status (0).
pub(crate) const ADMITTED_EXIT_CODE: i32 = 10;

/// `%ct` is the committer date. The author of the commit chooses it. It is
/// not a hosting-provider push receipt and not proof that the commit is an
/// ancestor of a protected branch.
const PREREGISTRATION_TIME_BASIS: &str = "git_committer_date";
const PREREGISTRATION_TIME_LIMIT: &str =
    "git committer date is set by the commit author and is not a push receipt or protected-branch ancestry check";

struct VerifiedPlan {
    raw_sha256: String,
    typed_sha256: String,
    commit: String,
    committed_unix_ms: u64,
}

fn git_output(repo: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = std::process::Command::new("git")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| format!("preregistration git verification: {e}"))?;
    if !output.status.success() {
        return Err("preregistration git object missing or invalid".into());
    }
    Ok(output.stdout)
}

fn verify_plan_file(
    repo: &Path,
    commit: &str,
    file: &Path,
    pinned: &str,
) -> Result<VerifiedPlan, String> {
    use std::path::Component;
    if !legacy::hash_string(pinned)
        || !matches!(commit.len(), 40 | 64)
        || !commit.bytes().all(|b| b.is_ascii_hexdigit())
        || file.as_os_str().is_empty()
        || file
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err("invalid preregistration hash, commit or repository-relative plan path".into());
    }
    if git_output(repo, &["cat-file", "-t", commit])? != b"commit\n" {
        return Err("preregistration object is not a commit".into());
    }
    let path = file.to_str().ok_or("non-UTF8 plan path")?;
    let object = format!("{commit}:{path}");
    let size = git_output(repo, &["cat-file", "-s", &object])?;
    let size = std::str::from_utf8(&size)
        .map_err(|e| e.to_string())?
        .trim()
        .parse::<usize>()
        .map_err(|e| e.to_string())?;
    if size > 1024 * 1024 {
        return Err("preregistration plan exceeds 1 MiB".into());
    }
    let raw = git_output(repo, &["cat-file", "blob", &object])?;
    let mut disk = Vec::new();
    std::fs::File::open(repo.join(file))
        .map_err(|e| e.to_string())?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut disk)
        .map_err(|e| e.to_string())?;
    let raw_sha256 = format!("{:x}", Sha256::digest(&raw));
    if raw != disk || raw_sha256 != pinned {
        return Err("preregistration hash or committed plan bytes mismatch".into());
    }
    let timestamp = git_output(repo, &["show", "-s", "--format=%ct", commit])?;
    let committed_unix_ms = std::str::from_utf8(&timestamp)
        .map_err(|e| e.to_string())?
        .trim()
        .parse::<u64>()
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .filter(|ms| *ms > 0)
        .ok_or("invalid preregistration commit timestamp")?;
    let plan: Plan = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    Ok(VerifiedPlan {
        raw_sha256,
        typed_sha256: digest(&plan)?,
        commit: commit.to_owned(),
        committed_unix_ms,
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    declared_unix_ms: u64,
    binary_sha256: String,
    profile_sha256: String,
    chrome_trials_per_cell: usize,
    training_per_class: usize,
    evaluation_per_class: usize,
    lower_quantile_ppm: u32,
    upper_quantile_ppm: u32,
    accuracy_margin: f64,
    familywise_alpha: f64,
    feature_spec: FrozenFeatureSpec,
    tau: f64,
    tie_label: u8,
    cells: Vec<CellPlan>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CellPlan {
    carrier: String,
    workload: String,
    /// Hash of the entire typed ChromeReference, including its wire observation.
    reference_sha256: String,
    chrome_binary_sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Chrome,
    AegisProfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Split {
    Baseline,
    Train,
    Evaluation,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    source: Source,
    split: Split,
    binary_sha256: String,
    profile_sha256: Option<String>,
    wire: WireObservation,
    trial: TrialRecord,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cell {
    carrier: String,
    workload: String,
    reference: ChromeReference,
    detector: FrozenDetector,
    samples: Vec<Sample>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Input {
    plan: Plan,
    plan_sha256: String,
    cells: Vec<Cell>,
}

fn digest<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_vec(value)
        .map(|bytes| format!("{:x}", Sha256::digest(bytes)))
        .map_err(|error| error.to_string())
}

fn values(post: &PostHandshakeObservation) -> [u64; 6] {
    [
        post.bursts,
        post.direction_prefix,
        post.duration_us,
        post.max_iat_us,
        post.selected_wire_frame_bytes,
        post.termination,
    ]
}

fn valid_plan(plan: &Plan) -> bool {
    use crate::privacy_features::Metric;
    let metrics = [
        Metric::Bursts,
        Metric::DirectionPrefix,
        Metric::DurationUs,
        Metric::MaxIatUs,
        Metric::TotalBytes,
        Metric::Termination,
    ];
    plan.schema == "aegis_chrome_baseline_plan_v1"
        && plan.declared_unix_ms > 0
        && legacy::hash_string(&plan.binary_sha256)
        && legacy::hash_string(&plan.profile_sha256)
        && (30..=10_000).contains(&plan.chrome_trials_per_cell)
        && (30..=20_000).contains(&plan.training_per_class)
        && (30..=20_000).contains(&plan.evaluation_per_class)
        && plan.lower_quantile_ppm < plan.upper_quantile_ppm
        && plan.upper_quantile_ppm <= 1_000_000
        && plan.accuracy_margin.is_finite()
        && plan.accuracy_margin > 0.0
        && plan.accuracy_margin <= 0.1
        && plan.familywise_alpha.is_finite()
        && plan.familywise_alpha > 0.0
        && plan.familywise_alpha <= 0.05
        && plan.feature_spec.bins_for_baseline().is_ok()
        // Four bins per axis, including all termination categories. Version 1's
        // 256-bin joint budget cannot express this six-axis resolution.
        && plan.feature_spec.version == 2
        && plan.feature_spec.axes.iter().all(|axis| axis.upper_exclusive_edges.len() >= 3)
        && metrics
            .iter()
            .all(|m| plan.feature_spec.axes.iter().any(|axis| axis.metric == *m))
        && plan.tau == 1.0
        && plan.tie_label <= 1
        && !plan.cells.is_empty()
        && plan.cells.len() <= 64
}

fn stats_match(sample: &Sample) -> bool {
    let s = &sample.trial.stats;
    values(&sample.wire.post_handshake)
        == [
            s.bursts,
            s.direction_prefix,
            s.duration_us,
            s.max_iat_us,
            s.selected_wire_frame_bytes,
            s.termination,
        ]
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn admit(input: &Input, pinned: &str, registration: &VerifiedPlan) -> Result<Value, String> {
    let plan = &input.plan;
    if !legacy::hash_string(pinned)
        || input.plan_sha256 != pinned
        || registration.raw_sha256 != pinned
        || digest(plan)? != registration.typed_sha256
    {
        return Err("missing or mismatched independently pinned preregistration hash".into());
    }
    if !valid_plan(plan) {
        return Err("invalid preregistration parameters or observation floor".into());
    }
    if input
        .cells
        .iter()
        .flat_map(|c| &c.samples)
        .any(|s| s.trial.unit.capture_started_unix_ms <= registration.committed_unix_ms)
    {
        return Err("preregistration commit must be before every capture".into());
    }
    if input.cells.len() != plan.cells.len() {
        return Err("incomplete cell population".into());
    }
    if input
        .cells
        .iter()
        .map(|cell| cell.samples.len())
        .sum::<usize>()
        > 100_000
    {
        return Err("baseline evidence exceeds 100000 observations".into());
    }
    let mut captures_by_cell = BTreeMap::new();
    for cell in &input.cells {
        for sample in &cell.samples {
            let key = (&cell.carrier, &cell.workload);
            if captures_by_cell
                .insert(&sample.trial.unit.capture_sha256, key)
                .is_some_and(|prior| prior != key)
            {
                return Err("capture reused across cell populations".into());
            }
        }
    }
    let mut keys = BTreeSet::new();
    let mut receipts = Vec::new();
    for expected in &plan.cells {
        if !keys.insert((&expected.carrier, &expected.workload)) {
            return Err("duplicate preregistered cell population".into());
        }
        // H3 has no complete first-flight SETTINGS observation in WireObservation.
        // Never admit its H2 placeholder fields as exact HTTP/3 parity.
        if !matches!(expected.carrier.as_str(), "secure-h2" | "web-response")
            || !matches!(expected.workload.as_str(), "short" | "bulk" | "idle")
        {
            return Err(
                "unsupported carrier/workload: complete first-flight evidence required".into(),
            );
        }
        let matching: Vec<_> = input
            .cells
            .iter()
            .filter(|cell| cell.carrier == expected.carrier && cell.workload == expected.workload)
            .collect();
        if matching.len() != 1 {
            return Err("missing or repeated cell population".into());
        }
        receipts.push(admit_cell(plan, expected, matching[0])?);
    }
    Ok(json!({
        "artifact_schema": "aegis_privacy_chrome_baseline_receipt_v1",
        "mode": "chrome_baseline_v1", "admitted": true,
        "preregistration_sha256": pinned,
        "preregistration_commit": registration.commit,
        "preregistration_committed_unix_ms": registration.committed_unix_ms,
        "preregistration_time_basis": PREREGISTRATION_TIME_BASIS,
        "preregistration_time_limit": PREREGISTRATION_TIME_LIMIT,
        "evidence_sha256": digest(&input.cells)?,
        "binary_sha256": plan.binary_sha256, "profile_sha256": plan.profile_sha256,
        "cells": receipts,
        "full_chrome_parity": false,
        "population_false_positive_rate": "unknown", "population_false_negative_rate": "unknown",
        "population_total_variation": "unknown", "population_kl": "unknown",
        "population_distance_established": false, "statistical_independence_proven": false,
        "whole_flow_privacy_guarantee": false, "real_network_claim": false,
        "automatic_policy_adoption": false, "thresholds_adjusted_to_result": false,
    }))
}

fn admit_cell(plan: &Plan, expected: &CellPlan, cell: &Cell) -> Result<Value, String> {
    use crate::privacy_release_gate::ChromeReferenceKind;
    let fail = |reason: &str| format!("{} / {}: {reason}", cell.carrier, cell.workload);
    if !legacy::hash_string(&expected.reference_sha256)
        || !legacy::hash_string(&expected.chrome_binary_sha256)
        || digest(&cell.reference)? != expected.reference_sha256
        || cell.reference.kind != ChromeReferenceKind::LiveNamespaceCapture
        || !cell.reference.live_chrome_capture
        || !legacy::hash_string(&cell.reference.capture_sha256)
        || cell.reference.profile_name != "aegis-chrome-profile"
        || cell.reference.observation.handshake.alpn != "h2"
        || cell.reference.observation.handshake.client_hello.ja4 == "unobserved"
        || cell
            .reference
            .observation
            .handshake
            .client_hello
            .cipher_suites
            .is_empty()
        || cell
            .reference
            .observation
            .handshake
            .client_hello
            .supported_versions
            .is_empty()
        || !legacy::handshake_bound(&cell.reference.observation.handshake)
    {
        return Err(fail("Chrome reference binding or liveness mismatch"));
    }
    let expected_count =
        plan.chrome_trials_per_cell + 2 * (plan.training_per_class + plan.evaluation_per_class);
    if cell.samples.len() != expected_count {
        return Err(fail("incomplete sample population"));
    }
    let detector = &cell.detector;
    if digest(&detector.feature_spec)? != digest(&plan.feature_spec)?
        || detector.tau != plan.tau
        || detector.tie_label != plan.tie_label
        || detector.bins_frozen_unix_ms <= plan.declared_unix_ms
    {
        return Err(fail("detector differs from preregistered rule"));
    }
    let mut counts = [0_usize; 5];
    let mut training = Vec::new();
    let mut evaluation = Vec::new();
    let mut baseline = Vec::new();
    let mut unique_trials = BTreeSet::new();
    let mut unique_flows = BTreeSet::new();
    let mut capture_declarations = BTreeMap::new();
    let mut baseline_ids = BTreeSet::new();
    let mut other_ids = BTreeSet::new();
    for sample in &cell.samples {
        let chrome = sample.source == Source::Chrome;
        let source_bound = if chrome {
            sample.binary_sha256 == expected.chrome_binary_sha256 && sample.profile_sha256.is_none()
        } else {
            sample.binary_sha256 == plan.binary_sha256
                && sample.profile_sha256.as_ref() == Some(&plan.profile_sha256)
        };
        if !source_bound || sample.trial.label != u8::from(!chrome) {
            return Err(fail("sample source binding or class label mismatch"));
        }
        let u = &sample.trial.unit;
        if u.capture_started_unix_ms <= plan.declared_unix_ms {
            return Err(fail(
                "preregistration must be before every capture, including calibration and training",
            ));
        }
        if !legacy::hash_string(&u.capture_sha256)
            || u.capture_finished_unix_ms < u.capture_started_unix_ms
            || [
                &u.session_id,
                &u.trial_id,
                &u.network_id,
                &u.time_holdout_id,
                &u.flow_id,
            ]
            .iter()
            .any(|id| !token(id))
            || sample.trial.outcome != 1
            || sample.trial.stats.selected_packet_rows == 0
            || sample.trial.stats.selected_wire_frame_bytes == 0
            || !stats_match(sample)
        {
            return Err(fail("incomplete or inconsistent capture observation"));
        }
        if !unique_trials.insert(&u.trial_id) || !unique_flows.insert(&u.flow_id) {
            return Err(fail("duplicate trial/flow population"));
        }
        let declaration = (
            sample.split as u8,
            &u.network_id,
            u.capture_started_unix_ms,
            u.capture_finished_unix_ms,
        );
        if capture_declarations
            .insert(&u.capture_sha256, declaration)
            .is_some_and(|prior| prior != declaration)
        {
            return Err(fail(
                "capture reused across splits or conflicting capture declarations",
            ));
        }
        if u.capture_sha256 == cell.reference.capture_sha256 {
            return Err(fail("pinned reference reused as a new observation"));
        }
        let ids = if sample.split == Split::Baseline {
            &mut baseline_ids
        } else {
            &mut other_ids
        };
        for (kind, id) in [
            (0, &u.session_id),
            (1, &u.trial_id),
            (2, &u.flow_id),
            (3, &u.capture_sha256),
            (4, &u.network_id),
            (5, &u.time_holdout_id),
        ] {
            ids.insert((kind, id));
        }
        if !legacy::handshake_bound(&sample.wire.handshake)
            || !legacy::tls_handshake_matches(
                &cell.reference.observation.handshake,
                &sample.wire.handshake,
            )
        {
            return Err(fail(
                "first flight does not exactly match pinned Chrome family/ALPN/H2 fields",
            ));
        }
        match (sample.split, sample.source) {
            (Split::Baseline, Source::Chrome) => {
                counts[0] += 1;
                baseline.push(sample);
            }
            (Split::Baseline, Source::AegisProfile) => {
                return Err(fail("non-Chrome calibration population"))
            }
            (Split::Train, source) => {
                counts[1 + usize::from(source == Source::AegisProfile)] += 1;
                training.push(sample.trial.clone());
            }
            (Split::Evaluation, source) => {
                counts[3 + usize::from(source == Source::AegisProfile)] += 1;
                evaluation.push(sample.trial.clone());
            }
        }
    }
    if counts
        != [
            plan.chrome_trials_per_cell,
            plan.training_per_class,
            plan.training_per_class,
            plan.evaluation_per_class,
            plan.evaluation_per_class,
        ]
    {
        return Err(fail("incomplete class/split population"));
    }
    if !baseline_ids.is_disjoint(&other_ids) {
        return Err(fail("calibration leaks into held-out/training populations"));
    }
    if digest(&training)? != digest(&detector.training)? {
        return Err(fail("detector training population mismatch"));
    }
    let mut intervals = [[0_u64; 2]; 6];
    for (axis, interval) in intervals.iter_mut().enumerate() {
        let mut observed: Vec<_> = baseline
            .iter()
            .map(|s| values(&s.wire.post_handshake)[axis])
            .collect();
        observed.sort_unstable();
        let last = observed.len() - 1;
        let lower = (u64::from(plan.lower_quantile_ppm) * last as u64 / 1_000_000) as usize;
        let upper = (u64::from(plan.upper_quantile_ppm) * last as u64).div_ceil(1_000_000) as usize;
        *interval = [observed[lower], observed[upper]];
    }
    // Calibration defines intervals; independent Chrome observations validate them.
    // ALL declared Chrome and AEGIS training/evaluation observations must fit.
    for sample in cell.samples.iter().filter(|s| s.split != Split::Baseline) {
        if values(&sample.wire.post_handshake)
            .iter()
            .zip(intervals)
            .any(|(v, [lo, hi])| *v < lo || *v > hi)
        {
            return Err(fail(if sample.source == Source::Chrome {
                "Chrome-vs-Chrome observation outside Chrome interval"
            } else {
                "AEGIS observation outside Chrome interval"
            }));
        }
    }
    // Baseline admission uses only frozen held-out classification counts, not
    // the unrelated legacy plugin TV/KL diagnostic and its 256-bin alphabet.
    let report = privacy_detector_eval::classify_baseline(detector, &evaluation)
        .map_err(|error| fail(&format!("held-out detector refused: {error}")))?;
    let n0 = report.observations_by_hypothesis[0] as f64;
    let n1 = report.observations_by_hypothesis[1] as f64;
    let accuracy = 0.5 * (report.true_negatives as f64 / n0 + report.true_positives as f64 / n1);
    // Weighted Hoeffding, two directions and a union bound across planned cells.
    // Does not require independence BETWEEN cells; independent observational units
    // WITHIN each held-out sample remain an experiment-design assumption.
    let radius = ((2.0 * plan.cells.len() as f64 / plan.familywise_alpha).ln()
        * (1.0 / n0 + 1.0 / n1)
        / 8.0)
        .sqrt();
    let upper = (accuracy.max(1.0 - accuracy) + radius).min(1.0);
    if upper > 0.5 + plan.accuracy_margin {
        return Err(fail("held-out detector distinguishes AEGIS(profile) from Chrome, or confidence is insufficient"));
    }
    Ok(json!({
        "carrier":cell.carrier, "workload":cell.workload,
        "reference_sha256":expected.reference_sha256,
        "chrome_binary_sha256":expected.chrome_binary_sha256,
        "label_0":"chrome", "label_1":"aegis_profile",
        "chrome_trials":counts[0], "training_per_class":plan.training_per_class,
        "evaluation_per_class":plan.evaluation_per_class,
        "interval_metrics":["bursts","direction_prefix","duration_us","max_iat_us","selected_wire_frame_bytes","termination"],
        "chrome_intervals_inclusive":intervals,
        "chrome_vs_chrome_baseline_passed":true, "first_flight_exact":true,
        "balanced_accuracy":accuracy, "two_direction_accuracy_upper":upper,
        "confidence_radius":radius, "declared_accuracy_margin":plan.accuracy_margin,
        "familywise_alpha":plan.familywise_alpha,
        "confidence_method":"weighted_hoeffding_two_sided_bonferroni",
        "confidence_assumes_independent_units":true,
        "detector_training_sha256":digest(&detector.training)?,
        "held_out_detector_evaluated":true, "training_separation_checked":true,
    }))
}

pub(crate) fn run(
    input: &Path,
    binary: &Path,
    output: &Path,
    pinned: &str,
    repo: &Path,
    commit: &str,
    plan_file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(256 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 256 * 1024 * 1024 {
        return Err("baseline input exceeds 256 MiB".into());
    }
    let input: Input = serde_json::from_slice(&bytes)?;
    let decision = if legacy::sha256_file(binary)? != input.plan.binary_sha256 {
        Err("release binary hash does not match the preregistration".into())
    } else {
        verify_plan_file(repo, commit, plan_file, pinned)
            .and_then(|registration| admit(&input, pinned, &registration))
    };
    let body = match &decision {
        Ok(receipt) => {
            json!({"decision":"admitted_baseline_mode", "receipt":receipt, "refusal":null})
        }
        Err(reason) => json!({"decision":"refused", "receipt":null, "refusal":reason}),
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(output)?;
    serde_json::to_writer_pretty(&mut file, &body)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    decision.map(|_| ()).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_hello_family::{ClientHelloFamily, Transport};
    use crate::privacy_detector_eval::Unit;
    use crate::privacy_features::{Axis, Metric};
    use crate::privacy_release_gate::{ChromeReferenceKind, HandshakeObservation};
    use crate::privacy_study::packet_rows::TrialStats;

    fn hash(n: usize) -> String {
        format!("{:x}", Sha256::digest(n.to_le_bytes()))
    }

    fn fixture() -> Input {
        let (hello, _) = crate::client_hello_family::two_chrome_handshakes();
        let wire = WireObservation {
            handshake: HandshakeObservation {
                client_hello_sha256: hash(1),
                client_hello: ClientHelloFamily::from_handshake(&hello, Transport::Tcp).unwrap(),
                alpn: "h2".into(),
                h2_preface_sha256: hash(2),
                h2_settings_sha256: hash(3),
                h2_window_update_increment: 15663105,
                headers_priority_weight: 219,
                h2_headers_priority_exclusive: false,
                h2_headers_priority_dependency: 0,
                h2_client_pings: 0,
                quic_h3: None,
            },
            post_handshake: PostHandshakeObservation {
                bursts: 2,
                direction_prefix: 6,
                duration_us: 1000,
                max_iat_us: 100,
                selected_wire_frame_bytes: 500,
                termination: 1,
            },
        };
        let reference = ChromeReference {
            kind: ChromeReferenceKind::LiveNamespaceCapture,
            live_chrome_capture: true,
            capture_sha256: hash(4),
            profile_name: "aegis-chrome-profile".into(),
            observation: wire.clone(),
        };
        let spec = FrozenFeatureSpec {
            version: 2,
            burst_gap_us: 1000,
            axes: [
                Metric::Bursts,
                Metric::DirectionPrefix,
                Metric::DurationUs,
                Metric::MaxIatUs,
                Metric::TotalBytes,
                Metric::Termination,
            ]
            .into_iter()
            .zip([2, 6, 1000, 100, 500, 1])
            .map(|(metric, edge)| Axis {
                metric,
                upper_exclusive_edges: vec![edge, edge + 1, edge + 2],
            })
            .collect(),
        };
        let mut samples = Vec::new();
        for (split, n, start) in [
            (Split::Baseline, 200, 100),
            (Split::Train, 200, 200),
            (Split::Evaluation, 1000, 400),
        ] {
            for source in [Source::Chrome, Source::AegisProfile] {
                if split == Split::Baseline && source != Source::Chrome {
                    continue;
                }
                for i in 0..n {
                    let index = samples.len() + 100;
                    let mut wire = wire.clone();
                    wire.post_handshake.bursts = 2 + (i % 3) as u64;
                    wire.post_handshake.direction_prefix = 6 + (i % 2) as u64;
                    wire.post_handshake.duration_us = 900 + (i % 201) as u64;
                    wire.post_handshake.max_iat_us = 90 + (i % 21) as u64;
                    wire.post_handshake.selected_wire_frame_bytes = 500 + (i % 31) as u64;
                    wire.post_handshake.termination = 1 + (i % 2) as u64;
                    // Calibration includes both endpoints; the other populations stay inside.
                    if split == Split::Baseline && i == n - 1 {
                        wire.post_handshake.duration_us = 1100;
                    }
                    let p = &wire.post_handshake;
                    samples.push(Sample {
                        source,
                        split,
                        binary_sha256: hash(if source == Source::Chrome { 10 } else { 11 }),
                        profile_sha256: (source == Source::AegisProfile).then(|| hash(12)),
                        trial: TrialRecord {
                            label: u8::from(source == Source::AegisProfile),
                            outcome: 1,
                            stats: TrialStats {
                                bursts: p.bursts,
                                direction_prefix: p.direction_prefix,
                                duration_us: p.duration_us,
                                max_iat_us: p.max_iat_us,
                                selected_wire_frame_bytes: p.selected_wire_frame_bytes,
                                selected_packet_rows: 10,
                                termination: p.termination,
                                ..TrialStats::default()
                            },
                            unit: Unit {
                                session_id: format!("s{index}"),
                                trial_id: format!("t{index}"),
                                network_id: format!("net{start}"),
                                time_holdout_id: format!("time{start}"),
                                capture_sha256: hash(index),
                                capture_started_unix_ms: start * 1000,
                                capture_finished_unix_ms: start * 1000 + 1,
                                flow_id: format!("f{index}"),
                            },
                        },
                        wire,
                    });
                }
            }
        }
        let detector = FrozenDetector {
            version: 1,
            feature_spec_sha256: digest(&spec).unwrap(),
            feature_spec: spec.clone(),
            bins_frozen_unix_ms: 300_000,
            tau: 1.0,
            tie_label: 0,
            training: samples
                .iter()
                .filter(|s| s.split == Split::Train)
                .map(|s| s.trial.clone())
                .collect(),
        };
        let plan = Plan {
            schema: "aegis_chrome_baseline_plan_v1".into(),
            declared_unix_ms: 50_000,
            binary_sha256: hash(11),
            profile_sha256: hash(12),
            chrome_trials_per_cell: 200,
            training_per_class: 200,
            evaluation_per_class: 1000,
            lower_quantile_ppm: 0,
            upper_quantile_ppm: 1_000_000,
            accuracy_margin: 0.1,
            familywise_alpha: 0.05,
            feature_spec: spec,
            tau: 1.0,
            tie_label: 0,
            cells: vec![CellPlan {
                carrier: "secure-h2".into(),
                workload: "short".into(),
                reference_sha256: digest(&reference).unwrap(),
                chrome_binary_sha256: hash(10),
            }],
        };
        Input {
            plan_sha256: digest(&plan).unwrap(),
            plan,
            cells: vec![Cell {
                carrier: "secure-h2".into(),
                workload: "short".into(),
                reference,
                detector,
                samples,
            }],
        }
    }

    fn reseal(input: &mut Input) {
        input.plan_sha256 = digest(&input.plan).unwrap();
    }
    fn check(input: &Input) -> Result<Value, String> {
        admit(input, &input.plan_sha256, &test_registration(input))
    }
    fn test_registration(input: &Input) -> VerifiedPlan {
        VerifiedPlan {
            raw_sha256: input.plan_sha256.clone(),
            typed_sha256: digest(&input.plan).unwrap(),
            commit: "a".repeat(40),
            committed_unix_ms: 1,
        }
    }
    fn refused(input: &Input, reason: &str) {
        let error = check(input).unwrap_err();
        assert!(error.contains(reason), "expected {reason:?}, got {error:?}");
    }

    #[test]
    fn chrome_vs_chrome_natural_noise_and_matched_aegis_pass() {
        let input = fixture();
        let receipt = check(&input).unwrap();
        assert_eq!(receipt["admitted"], true);
        assert_eq!(receipt["full_chrome_parity"], false);
        assert_eq!(receipt["cells"][0]["balanced_accuracy"], 0.5);
        for interval in receipt["cells"][0]["chrome_intervals_inclusive"]
            .as_array()
            .unwrap()
        {
            assert!(interval[0].as_u64().unwrap() < interval[1].as_u64().unwrap());
        }
    }

    #[test]
    fn aegis_outside_any_of_the_six_chrome_intervals_is_refused() {
        for axis in 0..6 {
            let mut input = fixture();
            let sample = input.cells[0]
                .samples
                .iter_mut()
                .find(|s| s.source == Source::AegisProfile && s.split == Split::Evaluation)
                .unwrap();
            match axis {
                0 => {
                    sample.wire.post_handshake.bursts = 9999;
                    sample.trial.stats.bursts = 9999;
                }
                1 => {
                    sample.wire.post_handshake.direction_prefix = 9999;
                    sample.trial.stats.direction_prefix = 9999;
                }
                2 => {
                    sample.wire.post_handshake.duration_us = 9999;
                    sample.trial.stats.duration_us = 9999;
                }
                3 => {
                    sample.wire.post_handshake.max_iat_us = 9999;
                    sample.trial.stats.max_iat_us = 9999;
                }
                4 => {
                    sample.wire.post_handshake.selected_wire_frame_bytes = 9999;
                    sample.trial.stats.selected_wire_frame_bytes = 9999;
                }
                _ => {
                    sample.wire.post_handshake.termination = 9999;
                    sample.trial.stats.termination = 9999;
                }
            }
            refused(&input, "outside Chrome interval");
        }
    }

    #[test]
    fn detector_distinguishing_aegis_from_chrome_is_refused_even_inside_intervals() {
        let mut input = fixture();
        for sample in &mut input.cells[0].samples {
            if sample.split != Split::Baseline {
                let duration = if sample.source == Source::Chrome {
                    900
                } else {
                    1100
                };
                sample.wire.post_handshake.duration_us = duration;
                sample.trial.stats.duration_us = duration;
            }
        }
        input.cells[0].detector.training = input.cells[0]
            .samples
            .iter()
            .filter(|s| s.split == Split::Train)
            .map(|s| s.trial.clone())
            .collect();
        refused(&input, "detector distinguishes");
    }

    #[test]
    fn registration_after_any_capture_is_refused() {
        let mut input = fixture();
        input.plan.declared_unix_ms = 100_000;
        reseal(&mut input);
        refused(&input, "before every capture");
        let input = fixture();
        let mut registration = test_registration(&input);
        registration.committed_unix_ms =
            input.cells[0].samples[0].trial.unit.capture_started_unix_ms;
        assert!(admit(&input, &input.plan_sha256, &registration)
            .unwrap_err()
            .contains("commit must be before"));
    }

    #[test]
    fn coarse_one_boundary_feature_axes_are_refused() {
        for axis in 0..6 {
            let mut input = fixture();
            input.plan.feature_spec.axes[axis]
                .upper_exclusive_edges
                .truncate(1);
            reseal(&mut input);
            refused(&input, "observation floor");
        }
    }

    #[test]
    fn missing_registration_small_populations_and_reference_substitution_are_refused() {
        let mut input = fixture();
        input.plan_sha256.clear();
        refused(&input, "preregistration hash");
        input = fixture();
        input.cells[0].samples.pop();
        refused(&input, "population");
        input = fixture();
        input.cells.clear();
        refused(&input, "cell population");
        input = fixture();
        input.cells[0]
            .reference
            .observation
            .post_handshake
            .duration_us += 1;
        refused(&input, "reference binding");
        input = fixture();
        input.cells[0].samples[0].binary_sha256 = hash(9000);
        refused(&input, "source binding");
    }

    #[test]
    fn training_leakage_and_first_flight_mismatch_are_refused() {
        let mut input = fixture();
        let training = input.cells[0].detector.training[0].unit.clone();
        let eval = input.cells[0]
            .samples
            .iter_mut()
            .find(|s| s.split == Split::Evaluation)
            .unwrap();
        eval.trial.unit.session_id = training.session_id;
        refused(&input, "held-out");
        input = fixture();
        input.cells[0].samples[0].wire.handshake.h2_client_pings += 1;
        refused(&input, "first flight");
    }

    #[test]
    fn changed_plan_cannot_be_resealed_without_changing_the_external_pin() {
        let mut input = fixture();
        let pin = input.plan_sha256.clone();
        input.plan.accuracy_margin = 0.09;
        reseal(&mut input);
        assert!(admit(&input, &pin, &test_registration(&input))
            .unwrap_err()
            .contains("preregistration hash"));
        input.plan.chrome_trials_per_cell = 29;
        reseal(&mut input);
        refused(&input, "observation floor");
    }

    #[test]
    fn chrome_validation_outlier_is_not_used_to_widen_calibration() {
        let mut input = fixture();
        let sample = input.cells[0]
            .samples
            .iter_mut()
            .find(|s| s.source == Source::Chrome && s.split == Split::Evaluation)
            .unwrap();
        sample.wire.post_handshake.duration_us = 5000;
        sample.trial.stats.duration_us = 5000;
        refused(
            &input,
            "Chrome-vs-Chrome observation outside Chrome interval",
        );
    }

    #[test]
    fn insufficient_confidence_and_missing_class_are_refused() {
        let mut input = fixture();
        input.plan.accuracy_margin = 0.001;
        reseal(&mut input);
        refused(&input, "confidence is insufficient");
        input = fixture();
        let sample = input.cells[0]
            .samples
            .iter_mut()
            .find(|s| s.split == Split::Evaluation)
            .unwrap();
        sample.split = Split::Train;
        refused(&input, "population");
    }

    #[test]
    fn duplicate_units_and_relabelled_aegis_none_cannot_supply_chrome_population() {
        let mut input = fixture();
        input.cells[0].samples[1] = input.cells[0].samples[0].clone();
        refused(&input, "duplicate");
        input = fixture();
        let sample = input.cells[0]
            .samples
            .iter_mut()
            .find(|s| s.source == Source::AegisProfile)
            .unwrap();
        sample.source = Source::Chrome;
        sample.trial.label = 0;
        refused(&input, "source binding");
    }

    #[test]
    fn inverted_detector_is_not_indistinguishability() {
        let mut input = fixture();
        for sample in &mut input.cells[0].samples {
            if sample.split == Split::Baseline {
                continue;
            }
            let positive =
                (sample.source == Source::AegisProfile) != (sample.split == Split::Evaluation);
            let duration = if positive { 1100 } else { 900 };
            sample.wire.post_handshake.duration_us = duration;
            sample.trial.stats.duration_us = duration;
        }
        input.cells[0].detector.training = input.cells[0]
            .samples
            .iter()
            .filter(|s| s.split == Split::Train)
            .map(|s| s.trial.clone())
            .collect();
        refused(&input, "detector distinguishes");
    }

    #[test]
    fn unsupported_h3_and_mutated_feature_spec_are_fail_closed() {
        let mut input = fixture();
        input.plan.cells[0].carrier = "enrolled-quic".into();
        input.cells[0].carrier = "enrolled-quic".into();
        reseal(&mut input);
        refused(&input, "unsupported carrier/workload");
        input = fixture();
        input.cells[0].detector.feature_spec.axes[0].upper_exclusive_edges[0] += 1;
        refused(&input, "preregistered rule");
    }

    #[test]
    fn missing_client_hello_is_refused_even_when_reference_hash_matches() {
        let mut input = fixture();
        input.cells[0].reference.observation.handshake.client_hello =
            ClientHelloFamily::unobserved();
        input.plan.cells[0].reference_sha256 = digest(&input.cells[0].reference).unwrap();
        reseal(&mut input);
        refused(&input, "reference binding");
    }

    #[test]
    fn alternate_file_entry_records_reason_and_never_overwrites_output() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("binary");
        std::fs::write(&binary, b"synthetic binary").unwrap();
        let mut input = fixture();
        input.plan.binary_sha256 = legacy::sha256_file(&binary).unwrap();
        for sample in &mut input.cells[0].samples {
            if sample.source == Source::AegisProfile {
                sample.binary_sha256 = input.plan.binary_sha256.clone();
            }
        }
        reseal(&mut input);
        let path = temp.path().join("input.json");
        let repo = temp.path();
        let plan_file = Path::new("plan.json");
        // A real Git object, not an asserted commit or a serde-derived pin.
        std::fs::write(
            repo.join(plan_file),
            serde_json::to_vec_pretty(&input.plan).unwrap(),
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(args)
                .env("GIT_AUTHOR_DATE", "1970-01-01T00:00:01 +0000")
                .env("GIT_COMMITTER_DATE", "1970-01-01T00:00:01 +0000")
                .output()
                .unwrap();
            assert!(out.status.success(), "{:?}", out);
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "--quiet"]);
        git(&["add", "plan.json"]);
        git(&[
            "-c",
            "user.name=Baseline Test",
            "-c",
            "user.email=baseline@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "preregister",
        ]);
        let commit = git(&["rev-parse", "HEAD"]);
        input.plan_sha256 = legacy::sha256_file(&repo.join(plan_file)).unwrap();
        assert_ne!(
            input.plan_sha256,
            digest(&input.plan).unwrap(),
            "pin must hash file bytes, not serde output"
        );
        assert!(verify_plan_file(repo, &commit, plan_file, &input.plan_sha256).is_ok());
        let original_plan = std::fs::read(repo.join(plan_file)).unwrap();
        let mut changed_whitespace = original_plan.clone();
        changed_whitespace.push(b'\n');
        std::fs::write(repo.join(plan_file), changed_whitespace).unwrap();
        assert!(verify_plan_file(repo, &commit, plan_file, &input.plan_sha256).is_err());
        std::fs::write(repo.join(plan_file), original_plan).unwrap();
        assert!(verify_plan_file(repo, &"f".repeat(40), plan_file, &input.plan_sha256).is_err());
        std::fs::write(
            repo.join("uncommitted.json"),
            serde_json::to_vec(&input.plan).unwrap(),
        )
        .unwrap();
        assert!(verify_plan_file(
            repo,
            &commit,
            Path::new("uncommitted.json"),
            &input.plan_sha256
        )
        .is_err());
        let blob = git(&["rev-parse", "HEAD:plan.json"]);
        assert!(verify_plan_file(repo, &blob, plan_file, &input.plan_sha256).is_err());
        std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        let output = temp.path().join("receipt.json");
        run(
            &path,
            &binary,
            &output,
            &input.plan_sha256,
            repo,
            &commit,
            plan_file,
        )
        .unwrap();
        let before = std::fs::read(&output).unwrap();
        let body: Value = serde_json::from_slice(&before).unwrap();
        assert_eq!(body["decision"], "admitted_baseline_mode");
        assert_eq!(body["receipt"]["preregistration_committed_unix_ms"], 1000);
        assert_eq!(
            body["receipt"]["preregistration_time_basis"],
            "git_committer_date"
        );
        assert!(body["receipt"]["preregistration_time_limit"]
            .as_str()
            .unwrap_or("")
            .contains("not a push receipt"));
        assert_ne!(ADMITTED_EXIT_CODE, 0);
        assert!(run(
            &path,
            &binary,
            &output,
            &input.plan_sha256,
            repo,
            &commit,
            plan_file
        )
        .is_err());
        assert_eq!(std::fs::read(&output).unwrap(), before);
        let output = temp.path().join("refusal.json");
        assert!(run(
            &path,
            &binary,
            &output,
            &hash(50000),
            repo,
            &commit,
            plan_file
        )
        .is_err());
        let body: Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
        assert_eq!(body["decision"], "refused");
        assert!(body["receipt"].is_null());
        assert!(body["refusal"]
            .as_str()
            .unwrap()
            .contains("preregistration hash"));
        // Even a valid committed plan and raw-file pin cannot predate a capture
        // that started at the actual commit time (strict inequality).
        input.cells[0].samples[0].trial.unit.capture_started_unix_ms = 1000;
        std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        let output = temp.path().join("late-commit.json");
        assert!(run(
            &path,
            &binary,
            &output,
            &input.plan_sha256,
            repo,
            &commit,
            plan_file
        )
        .is_err());
        let body: Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
        assert!(body["refusal"]
            .as_str()
            .unwrap()
            .contains("commit must be before every capture"));
    }

    #[test]
    fn default_file_gate_keeps_legacy_receipt_and_exact_equality() {
        use crate::privacy_release_gate::{DeclaredLimits, PrivacyReleaseEvidence};
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("binary");
        std::fs::write(&binary, b"synthetic binary").unwrap();
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let cell = fixture().cells.remove(0);
        let mut evidence = PrivacyReleaseEvidence {
            binary_sha256: legacy::sha256_file(&binary).unwrap(),
            profile_sha256: hash(12),
            backend_id: "secure-h2".into(),
            candidate: cell.reference.observation.clone(),
            chrome_reference: cell.reference,
            plugin_minimum_sum_error: None,
            detector: Some(detector),
            trials,
            asserts_population_guarantee: false,
        };
        let limits = DeclaredLimits {
            declared_unix_ms: 250,
            max_empirical_fpr: 0.5,
            max_empirical_fnr: 0.5,
            min_observations_per_hypothesis: 2,
        };
        let path = temp.path().join("input.json");
        let output = temp.path().join("default.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&json!({"evidence":evidence,"limits":limits})).unwrap(),
        )
        .unwrap();
        legacy::run(&path, &binary, &output).unwrap();
        let receipt: Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!(
            receipt["receipt"]["artifact_schema"],
            "aegis_privacy_release_receipt_v1"
        );
        assert_eq!(receipt["receipt"]["full_chrome_parity"], true);
        evidence.candidate.post_handshake.duration_us += 1;
        std::fs::write(
            &path,
            serde_json::to_vec(&json!({"evidence":evidence,"limits":limits})).unwrap(),
        )
        .unwrap();
        let output = temp.path().join("default-refused.json");
        assert!(legacy::run(&path, &binary, &output).is_err());
        let refusal: Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!(
            refusal["refusal"],
            "post-handshake behavior does not match the chrome reference"
        );
        // A baseline document cannot accidentally opt in through the legacy entry.
        std::fs::write(&path, serde_json::to_vec(&fixture()).unwrap()).unwrap();
        assert!(legacy::run(&path, &binary, &temp.path().join("no-opt-in.json")).is_err());
    }
}
