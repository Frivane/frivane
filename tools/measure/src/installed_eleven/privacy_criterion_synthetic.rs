//! Full finite inner-law contracts for E3. All files are private observer inputs.
//! Runtime draws deliberately have NO secret-label field. Only the separately
//! hash-bound held-out read calibration supplies labels. No optimizer is run.
use super::super::{acceptance::*, preregistration::VerifiedPlan, *};
use aegis_core::{
    carrier_runtime::PrivacySettings,
    traffic_privacy::{
        adaptive_channel::AdaptiveObjective,
        channel_calibration::{CalibrationArtifact, Direction, Purpose},
        general_coupling::{FiniteDistribution, GreedyCoupling, IterativeCoupling},
        liu_channel::BoundContext,
        rate_distortion::FiniteSamplerLaw,
    },
};

const METHOD: &str = "finite_multinomial_hoeffding_union_v1";

fn sample_unit(name: &str) -> &'static str {
    if name.starts_with("sampler/") {
        "runtime_draws_in_direction_row"
    } else if name.starts_with("calibration/") {
        "heldout_independent_calibration_units_in_direction"
    } else if name.starts_with("wasserstein/") {
        "actual_reads_in_direction_class"
    } else if name.starts_with("conditional_codec/") {
        "codec_steps_in_direction_state"
    } else if name.starts_with("conditional_emitted/") {
        "emitted_tokens_in_direction_state"
    } else {
        "minimum_heldout_units_and_runtime_row_draws"
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    profile: PrivacySettings,
    laws: [Option<FiniteSamplerLaw>; 2],
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Split {
    calibration: Option<[Artifact; 2]>,
    runtime_units: Vec<String>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrialDesign {
    id: u64,
    unit_sha256: String,
    /// Liu only; the exact frozen Open / PolicyAck context, kept private.
    context: Option<BoundContext>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    version: u8,
    work: Work,
    run_id: String,
    workload: Value,
    reference: Reference,
    split: Split,
    trials: Vec<TrialDesign>,
    peers: [Option<Artifact>; 2],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    schema: String,
    version: u8,
    work: Work,
    run_id: String,
    role: String,
    profile_sha256: String,
    binary_sha256: String,
    config_sha256: String,
    sampler_law_sha256: [Option<String>; 2],
    trials: Vec<Trial>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    id: u64,
    unit_sha256: String,
    outcome: TrialOutcome,
    observed_until_ns: u64,
    admission: Option<Admission>,
    directions: [Trace; 2],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    context: BoundContext,
    /// Digest of the exact canonical BoundContext, agreed before target dial.
    peer_context_sha256: String,
    open_ns: u64,
    admitted_ns: u64,
    target_dial_ns: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    draws: Vec<Draw>,
    records: Vec<Record>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draw {
    record: u64,
    read_bytes: usize,
    row: usize,
    action: usize,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Data,
    End,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Prefix,
    Emitted,
    Authenticated,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    record: u64,
    kind: Kind,
    stage: Stage,
    data_bytes: usize,
    /// Source at sender, authenticated decoded bytes at receiver. Not ciphertext.
    payload_sha256: Option<String>,
    /// MEC only: public codec computation/receive prefix and actual wire prefix.
    tokens: Vec<usize>,
    wire_tokens: usize,
    /// Hash of the ENTIRE resolved masked record (capacity+18), not payload.
    masked_sha256: Option<String>,
}

fn hash<T: Serialize>(value: &T) -> Result<String, &'static str> {
    Ok(digest(
        &serde_json::to_vec(value).map_err(|_| "privacy_contract_schema")?,
    ))
}
fn load<T: serde::de::DeserializeOwned>(a: &Artifact) -> Result<T, &'static str> {
    hash_file(a)?;
    let bytes = read_bounded(&a.path, MAX_JSON).map_err(|_| "privacy_contract_size_or_read")?;
    if digest(&bytes) != a.sha256 {
        return Err("input_hash_mismatch");
    }
    strict_json::from_slice(&bytes).map_err(|_| "privacy_contract_schema")
}
fn bundle(data: &Value) -> Result<Bundle, &'static str> {
    let Some(a) = data.get("privacy_acceptance_file") else {
        return Err("client_export_missing");
    };
    if data.as_object().is_none_or(|v| v.len() != 1) {
        return Err("privacy_contract_wrapper");
    }
    let b: Bundle = load(&decode(a)?)?;
    if b.schema != "aegis.privacy-acceptance" || b.version != 1 {
        return Err("privacy_contract_version");
    }
    if b.peers[0].is_none() {
        return Err("client_export_missing");
    }
    if b.peers[1].is_none() {
        return Err("relay_export_missing");
    }
    Ok(b)
}

pub(crate) fn check_input(work: Work, settings: &Value, data: &Value) -> Result<(), &'static str> {
    let b = bundle(data)?;
    let installed: PrivacySettings = decode(settings)?;
    if b.work != work
        || serde_json::to_value(&b.reference.profile).map_err(|_| "privacy_profile")?
            != serde_json::to_value(&installed).map_err(|_| "privacy_profile")?
    {
        return Err("privacy_installed_profile_substitution");
    }
    b.reference
        .profile
        .validate()
        .map_err(|_| "privacy_profile")?;
    for a in b.peers.iter().flatten() {
        let _: Peer = load(a)?;
    }
    Ok(()) // Structural prerequisite only. NOT the full criterion.
}

struct Metrics<'a> {
    plan: &'a VerifiedPlan,
    results: Vec<PrecisionResult>,
}
impl Metrics<'_> {
    /// Uniform coordinate Hoeffding + union bound. Error is split across ALL
    /// preregistered metrics, then across coordinates within the metric. The
    /// same transform at beta supplies a sufficient separated-alternative power
    /// calculation; arbitrary method strings never qualify.
    fn add(
        &mut self,
        name: String,
        n: u64,
        estimate: f64,
        domain_max: f64,
        error: impl Fn(f64) -> f64,
    ) -> Result<(), &'static str> {
        // A zero-range quantity is an exact identity, not a statistical
        // privacy/cost claim. It must not acquire an arbitrary positive limit.
        if domain_max == 0.0 {
            if self.plan.document.metrics.iter().any(|m| m.metric == name)
                || estimate != 0.0
                || error(0.05) != 0.0
            {
                return Err("privacy_degenerate_metric_must_be_structural");
            }
            return Ok(());
        }
        let m = self
            .plan
            .document
            .metrics
            .iter()
            .find(|m| m.metric == name)
            .ok_or("privacy_preregistered_metric_missing")?;
        if m.method != METHOD
            || m.sample_unit != sample_unit(&name)
            || m.planned_samples != n
            || n == 0
            || self.results.iter().any(|r| r.metric == name)
        {
            return Err("privacy_preregistered_method_unit_or_n");
        }
        let width = error(m.alpha / self.plan.document.metrics.len() as f64);
        let beta_width = error(1.0 - m.power);
        if !m.acceptance_limit.is_finite()
            || m.acceptance_limit < 0.0
            || m.acceptance_limit >= domain_max
            || !m.max_half_width.is_finite()
            || m.max_half_width < 0.0
            || m.max_half_width > m.acceptance_limit
            || !m.effect_size.is_finite()
            || m.effect_size < 0.0
            || m.effect_size > domain_max
        {
            return Err("privacy_trivial_preregistered_bounds");
        }
        if !estimate.is_finite()
            || !width.is_finite()
            || width < 0.0
            || width > m.max_half_width
            || width + beta_width > m.effect_size
            || estimate + width > m.acceptance_limit
        {
            return Err("privacy_precision_power_or_limit");
        }
        self.results.push(PrecisionResult {
            metric: name,
            samples: n,
            achieved_half_width: width,
        });
        Ok(())
    }
}
fn radius(n: u64, cells: usize, alpha: f64) -> f64 {
    ((2.0 * cells as f64 / alpha).ln() / (2.0 * n as f64))
        .sqrt()
        .min(1.0)
}
fn entropy(p: &[f64]) -> f64 {
    -p.iter()
        .filter(|p| **p > 0.0)
        .map(|p| p * p.log2())
        .sum::<f64>()
}
/// Safe finite-alphabet entropy continuity modulus for an L1 error bound.
fn continuity(l1: f64, alphabet: usize) -> f64 {
    if alphabet <= 1 {
        return 0.0;
    }
    let t = (l1 / 2.0).min(1.0 - 1.0 / alphabet as f64).max(0.0);
    let h = entropy(&[t, 1.0 - t]);
    (t * ((alphabet - 1) as f64).log2() + h).min((alphabet as f64).log2())
}
fn information(joint: &[f64], secrets: usize, outputs: usize, maximum: bool) -> f64 {
    let prior: Vec<f64> = joint.chunks(outputs).map(|r| r.iter().sum()).collect();
    let mut marginal = vec![0.0; outputs];
    for r in joint.chunks(outputs) {
        for (y, p) in r.iter().enumerate() {
            marginal[y] += p;
        }
    }
    if maximum {
        let mut worst = 0.0_f64;
        for (y, p) in marginal.iter().enumerate().filter(|(_, p)| **p > 0.0) {
            let posterior: Vec<f64> = (0..secrets).map(|s| joint[s * outputs + y] / p).collect();
            worst = worst.max(entropy(&prior) - entropy(&posterior));
        }
        worst
    } else {
        (entropy(&prior) + entropy(&marginal) - entropy(joint)).max(0.0)
    }
}
fn information_error(joint: &[f64], secrets: usize, outputs: usize, l1: f64, maximum: bool) -> f64 {
    if secrets == 1 || outputs == 1 {
        return 0.0;
    }
    if !maximum {
        return continuity(l1, secrets)
            + continuity(l1, outputs)
            + continuity(l1, secrets * outputs);
    }
    // No rare-output trimming. If any supported output has no positive lower
    // confidence mass, the only safe bound is the full secret entropy range.
    let mut worst = 0.0_f64;
    for y in 0..outputs {
        let mass: f64 = (0..secrets).map(|s| joint[s * outputs + y]).sum();
        if mass == 0.0 {
            continue;
        } // Structural zeros checked against finite kernel below.
        if mass <= l1 {
            return (secrets as f64).log2();
        }
        worst = worst.max(continuity(2.0 * l1 / (mass - l1), secrets));
    }
    (continuity(l1, secrets) + worst).min((secrets as f64).log2())
}

fn calibration(
    b: &Bundle,
    o: &Observation,
) -> Result<Option<[CalibrationArtifact; 2]>, &'static str> {
    if b.work == Work::MinimumEntropyCoupling {
        if b.split.calibration.is_some() {
            return Err("mec_foreign_calibration");
        }
        return Ok(None);
    }
    let refs = b
        .split
        .calibration
        .as_ref()
        .ok_or("heldout_calibration_missing")?;
    let artifacts = [
        load::<CalibrationArtifact>(&refs[0])?,
        load::<CalibrationArtifact>(&refs[1])?,
    ];
    let runtime: BTreeSet<_> = b.split.runtime_units.iter().collect();
    let mut purposes = BTreeSet::new();
    if b.reference.profile.liu_channel.is_some() {
        for t in &b.trials {
            purposes.insert(
                match t.context.as_ref().ok_or("liu_target_admission_missing")? {
                    BoundContext::PolicyAck { .. } => Purpose::PolicyAck,
                    BoundContext::Traffic { transport, .. } => match transport {
                        aegis_core::traffic_privacy::liu_channel::TrafficTransport::Tcp => {
                            Purpose::Tcp
                        }
                        aegis_core::traffic_privacy::liu_channel::TrafficTransport::Udp => {
                            Purpose::Udp
                        }
                    },
                },
            );
        }
        // Purpose populations have different priors (especially PolicyAck).
        // V1 requires a separate frozen composition, never a pooled substitute.
        if purposes.len() != 1 {
            return Err("liu_mixed_purpose_requires_separate_composition");
        }
    }
    let mut seen = BTreeSet::new();
    for (i, a) in artifacts.iter().enumerate() {
        a.validate_for(&b.reference.profile)
            .map_err(|_| "heldout_calibration_invalid")?;
        if o.bindings.get(if i == 0 {
            "client_binary"
        } else {
            "relay_binary"
        }) != Some(&privacy_export::hex(&a.binary_sha256))
        {
            return Err("calibration_binary_mismatch");
        }
        for r in a.training.iter().chain(&a.evaluation) {
            if !purposes.is_empty() && !purposes.contains(&r.scope.purpose) {
                return Err("liu_calibration_purpose_substitution");
            }
            let unit = privacy_export::hex(&r.unit_sha256);
            if runtime.contains(&unit) || !seen.insert(unit) {
                return Err("calibration_runtime_overlap_or_label_leakage");
            }
            if privacy_export::hex(&r.scope.workload_sha256) != b_workload(b)? || !r.source_eof {
                return Err("calibration_workload_or_eof");
            }
        }
    }
    Ok(Some(artifacts))
}
fn b_workload(b: &Bundle) -> Result<String, &'static str> {
    hash(&b.workload)
}

fn law_profile(b: &Bundle, d: usize, law: &FiniteSamplerLaw) -> Result<(), &'static str> {
    privacy_export::sampler(law)?;
    let p = &b.reference.profile;
    let (expected_joint, costs, allowed, exact) = if let Some(a) = &p.adaptive_channel {
        if law.rows != a.length_bin_upper.len()
            || law.outputs != a.actions.len()
            || law.secrets != a.joint_counts.len()
        {
            return Err("adaptive_kernel_dimensions");
        }
        let total = a.joint_counts.iter().flatten().sum::<u64>() as f64;
        let joint = a
            .joint_counts
            .iter()
            .flatten()
            .map(|n| *n as f64 / total)
            .collect::<Vec<_>>();
        let mut costs = Vec::new();
        let mut allowed = Vec::new();
        for (z, upper) in a.length_bin_upper.iter().enumerate() {
            let lower = if z == 0 {
                1
            } else {
                a.length_bin_upper[z - 1] + 1
            };
            for action in &a.actions {
                allowed.push(action.padded_bytes >= *upper);
                costs.push(
                    f64::from(action.padded_bytes.saturating_sub(lower))
                        + f64::from(action.delay_ms) * f64::from(a.delay_cost_per_ms),
                );
            }
        }
        (joint, costs, allowed, a.objective.is_some())
    } else if let Some(l) = &p.liu_channel {
        let k = l.class_weights.len();
        let n = l.payload_bytes();
        if law.rows != k * n || law.outputs != n || law.secrets != k {
            return Err("liu_kernel_dimensions");
        }
        let table = if d == 0 {
            &l.client_to_server_counts
        } else {
            &l.server_to_client_counts
        };
        let total = l.class_weights.iter().sum::<u64>() as f64;
        let mut joint = vec![0.0; k * k * n];
        let mut costs = Vec::new();
        for (c, row) in table.iter().enumerate() {
            let sum = row.iter().sum::<u64>() as f64;
            for (z, count) in row.iter().enumerate() {
                joint[c * k * n + c * n + z] =
                    l.class_weights[c] as f64 / total * *count as f64 / sum;
                for y in 0..n {
                    costs.push(z.abs_diff(y) as f64 / (n - 1) as f64);
                }
            }
        }
        // The optimizer's entire positive support must be causal. Do not trim
        // shrink cells or relabel the label-conditioned kernel as PASI.
        for z in 0..k * n {
            for y in 0..n {
                if y < z % n
                    && (law.counts[z * n + y] > 0
                        || law.optimization_probabilities[z * n + y] > 0.0)
                {
                    return Err("liu_noncausal_positive_support");
                }
            }
        }
        (joint, costs, vec![true; k * n * n], false)
    } else {
        return Err("privacy_wrong_consumer");
    };
    if law.exact_threshold_sampler != exact
        || law.allowed != allowed
        || expected_joint
            .iter()
            .zip(&law.input_joint)
            .any(|(a, b)| !close(*a, *b))
        || costs.iter().zip(&law.costs).any(|(a, b)| !close(*a, *b))
    {
        return Err("privacy_kernel_training_cost_or_support_substitution");
    }
    Ok(())
}

fn admission(
    b: &Bundle,
    design: &TrialDesign,
    t: &Trial,
    relay: bool,
) -> Result<usize, &'static str> {
    let Some(l) = &b.reference.profile.liu_channel else {
        if design.context.is_some() || t.admission.is_some() {
            return Err("foreign_target_admission");
        }
        return Ok(0);
    };
    let c = design
        .context
        .as_ref()
        .ok_or("liu_target_admission_missing")?;
    let a = t
        .admission
        .as_ref()
        .ok_or("liu_peer_target_admission_missing")?;
    let expected = match c {
        BoundContext::Traffic {
            host,
            port,
            transport,
            ..
        } => l
            .traffic_context(
                host,
                *port,
                match transport {
                    aegis_core::traffic_privacy::liu_channel::TrafficTransport::Tcp => {
                        aegis_core::secure_channel::Transport::Tcp
                    }
                    aegis_core::traffic_privacy::liu_channel::TrafficTransport::Udp => {
                        aegis_core::secure_channel::Transport::Udp
                    }
                },
            )
            .map_err(|_| "liu_unadmitted_target")?,
        BoundContext::PolicyAck { .. } => BoundContext::PolicyAck {
            class: l.policy_ack_class,
        },
    };
    if &expected != c
        || a.context != *c
        || a.peer_context_sha256 != hash(c)?
        || a.open_ns == 0
        || a.admitted_ns < a.open_ns
        || a.admitted_ns > t.observed_until_ns
        || match c {
            BoundContext::Traffic { .. } if relay => a
                .target_dial_ns
                .is_none_or(|n| n <= a.admitted_ns || n > t.observed_until_ns),
            _ => a.target_dial_ns.is_some(),
        }
    {
        return Err("liu_target_purpose_class_or_admission_order");
    }
    Ok(c.class())
}

struct Accum {
    draws: [Vec<Vec<u64>>; 2],
    input: [Vec<Vec<u64>>; 2],
    output: [Vec<Vec<u64>>; 2],
    codec: [Vec<Vec<u64>>; 2],
    emitted: [Vec<Vec<u64>>; 2],
    entropy_sum: f64,
    entropy_lower_sum: f64,
    entropy_steps: u64,
}
impl Accum {
    fn new(b: &Bundle) -> Self {
        let (rows, outputs, classes) = if let Some(a) = &b.reference.profile.adaptive_channel {
            (
                a.length_bin_upper.len(),
                a.actions.len(),
                a.joint_counts.len(),
            )
        } else if let Some(l) = &b.reference.profile.liu_channel {
            (
                l.payload_bytes() * l.class_weights.len(),
                l.payload_bytes(),
                l.class_weights.len(),
            )
        } else {
            (0, 0, 0)
        };
        let (states, tokens) = b
            .reference
            .profile
            .cover_stream
            .as_ref()
            .map_or((0, 0), |s| {
                (
                    s.conditional_model
                        .as_ref()
                        .map_or(1, |m| m.state_weights.len()),
                    s.weights.len(),
                )
            });
        Self {
            draws: std::array::from_fn(|_| vec![vec![0; outputs]; rows]),
            input: std::array::from_fn(|_| vec![vec![0; outputs]; classes]),
            output: std::array::from_fn(|_| vec![vec![0; outputs]; classes]),
            codec: std::array::from_fn(|_| vec![vec![0; tokens]; states]),
            emitted: std::array::from_fn(|_| vec![vec![0; tokens]; states]),
            entropy_sum: 0.0,
            entropy_lower_sum: 0.0,
            entropy_steps: 0,
        }
    }
}

fn records(
    b: &Bundle,
    d: usize,
    sender: &Trace,
    receiver: &Trace,
    outcome: TrialOutcome,
    class: usize,
    acc: &mut Accum,
) -> Result<(), &'static str> {
    if !receiver.draws.is_empty() {
        return Err("receiver_is_not_sender_read_boundary");
    }
    if sender.records.len() > MAX_SAMPLES
        || receiver.records.len() > sender.records.len()
        || sender.draws.len() > MAX_SAMPLES
    {
        return Err("privacy_record_population_size");
    }
    let mec = b.reference.profile.cover_stream.as_ref();
    let mut end = false;
    for (i, r) in sender.records.iter().enumerate() {
        if r.record != i as u64
            || end
            || r.stage == Stage::Authenticated
            || (r.stage == Stage::Prefix && i + 1 != sender.records.len())
            || (r.kind == Kind::End && r.data_bytes != 0)
            || (r.kind == Kind::Data && r.data_bytes == 0)
        {
            return Err("privacy_record_or_end_sequence");
        }
        if r.stage == Stage::Emitted {
            if r.payload_sha256.as_ref().is_none_or(|h| !hash_valid(h)) {
                return Err("source_record_digest_missing");
            }
            if r.kind == Kind::End && r.payload_sha256.as_ref() != Some(&digest(&[])) {
                return Err("privacy_nonempty_end");
            }
        }
        if r.stage == Stage::Prefix && (r.payload_sha256.is_some() || r.masked_sha256.is_some()) {
            return Err("privacy_prefix_claims_full_decode");
        }
        let peer = receiver.records.get(i);
        if let Some(p) = peer {
            if p.record != r.record
                || p.kind != r.kind
                || p.data_bytes != r.data_bytes
                || p.stage == Stage::Emitted
                || p.wire_tokens > r.wire_tokens
                || p.tokens != r.tokens[..p.tokens.len().min(r.tokens.len())]
                || (p.stage == Stage::Authenticated
                    && (r.stage != Stage::Emitted
                        || p.payload_sha256 != r.payload_sha256
                        || p.masked_sha256 != r.masked_sha256))
                || (p.stage == Stage::Prefix && i + 1 != receiver.records.len())
            {
                return Err("privacy_peer_record_decode_or_prefix_mismatch");
            }
            if p.stage == Stage::Prefix && (p.payload_sha256.is_some() || p.masked_sha256.is_some())
            {
                return Err("privacy_prefix_claims_full_decode");
            }
        }
        if let Some(s) = mec {
            if !sender.draws.is_empty() || r.data_bytes > s.payload_bytes() {
                return Err("mec_foreign_draw_or_capacity");
            }
            replay_cover(b, d, r, acc)?;
            if let Some(p) = peer {
                if p.tokens.len() != p.wire_tokens
                    || p.wire_tokens > r.wire_tokens
                    || (p.stage == Stage::Authenticated && p.tokens.len() != s.horizon)
                {
                    return Err("mec_incomplete_authenticated_record");
                }
            }
        } else if !r.tokens.is_empty() || r.wire_tokens != 0 || r.masked_sha256.is_some() {
            return Err("foreign_cover_tokens");
        }
        if outcome == TrialOutcome::Complete
            && (r.stage != Stage::Emitted || peer.is_none_or(|p| p.stage != Stage::Authenticated))
        {
            return Err("privacy_complete_trial_partial_decode");
        }
        end = r.kind == Kind::End && r.stage == Stage::Emitted;
    }
    if outcome == TrialOutcome::Complete && (!end || sender.records.len() != receiver.records.len())
    {
        return Err("privacy_complete_trial_end_missing");
    }
    if mec.is_some() {
        return Ok(());
    }
    let law = b.reference.laws[d]
        .as_ref()
        .ok_or("privacy_directional_sampler_missing")?;
    let mut data_records = 0;
    for (i, draw) in sender.draws.iter().enumerate() {
        let row = if let Some(a) = &b.reference.profile.adaptive_channel {
            a.length_bin_upper
                .iter()
                .position(|u| draw.read_bytes > 0 && draw.read_bytes <= usize::from(*u))
                .ok_or("adaptive_actual_read_bin")?
        } else {
            let p = law.outputs;
            if !(1..=p).contains(&draw.read_bytes) {
                return Err("liu_actual_read_length");
            }
            class * p + draw.read_bytes - 1
        };
        if draw.record != i as u64
            || draw.row != row
            || row >= law.rows
            || !law.active_rows[row]
            || draw.action >= law.outputs
            || law.counts[row * law.outputs + draw.action] == 0
        {
            return Err("privacy_draw_support_row_class_or_sequence");
        }
        if let Some(r) = sender.records.get(i) {
            if r.kind != Kind::Data || r.data_bytes != draw.read_bytes {
                return Err("privacy_draw_record_correspondence");
            }
            data_records += 1;
        } else if outcome == TrialOutcome::Complete || i + 1 != sender.draws.len() {
            return Err("privacy_unaccounted_draw");
        }
        acc.draws[d][row][draw.action] += 1;
        if b.reference.profile.liu_channel.is_some() {
            acc.input[d][class][draw.read_bytes - 1] += 1;
            acc.output[d][class][draw.action] += 1;
        }
    }
    if sender
        .records
        .iter()
        .filter(|r| r.kind == Kind::Data)
        .count()
        != data_records
    {
        return Err("privacy_record_missing_draw");
    }
    Ok(())
}

fn replay_cover(b: &Bundle, d: usize, r: &Record, acc: &mut Accum) -> Result<(), &'static str> {
    let s = b
        .reference
        .profile
        .cover_stream
        .as_ref()
        .ok_or("mec_profile_missing")?;
    let (initial, weights, next) = match &s.conditional_model {
        Some(m) => (
            m.initial_state,
            m.state_weights.clone(),
            m.next_states.clone(),
        ),
        None => (0, vec![s.weights.clone()], vec![vec![0; s.weights.len()]]),
    };
    if r.tokens.len() > s.horizon
        || r.wire_tokens > r.tokens.len()
        || (r.stage == Stage::Emitted
            && (r.tokens.len() != s.horizon || r.wire_tokens != s.horizon))
    {
        return Err("mec_record_horizon_or_wire_prefix");
    }
    let mut posterior =
        IterativeCoupling::new(s.capacity + 18, 256).map_err(|_| "mec_initialization")?;
    let mut state = initial;
    for (slot, token) in r.tokens.iter().enumerate() {
        if *token >= weights[state].len() || weights[state][*token] == 0 {
            return Err("mec_zero_support");
        }
        let cover =
            FiniteDistribution::new(weights[state].clone()).map_err(|_| "mec_cover_model")?;
        let message = posterior.posteriors()[posterior.next_block()].clone();
        let coupling =
            GreedyCoupling::new(message.clone(), cover.clone()).map_err(|_| "mec_coupling")?;
        let masses: Vec<f64> = coupling
            .cells()
            .iter()
            .map(|c| c.mass as f64 / coupling.denominator() as f64)
            .collect();
        let probs = |p: &FiniteDistribution| {
            p.weights()
                .iter()
                .map(|n| *n as f64 / p.total() as f64)
                .collect::<Vec<_>>()
        };
        acc.entropy_sum += entropy(&masses);
        acc.entropy_lower_sum += entropy(&probs(&message)).max(entropy(&probs(&cover)));
        acc.entropy_steps += 1;
        posterior
            .decode_step(cover, *token)
            .map_err(|_| "mec_posterior_evolution")?;
        acc.codec[d][state][*token] += 1;
        if slot < r.wire_tokens {
            acc.emitted[d][state][*token] += 1;
        }
        state = next[state][*token];
    }
    if r.stage == Stage::Emitted {
        let bytes: Vec<u8> = posterior
            .resolved_message()
            .map_err(|_| "mec_unresolved_full_record")?
            .into_iter()
            .map(|n| n as u8)
            .collect();
        if r.masked_sha256.as_ref() != Some(&digest(&bytes)) {
            return Err("mec_full_masked_decode_mismatch");
        }
    } else if r.masked_sha256.is_some() {
        return Err("mec_prefix_claims_full_decode");
    }
    Ok(())
}

fn sampler_metrics(
    b: &Bundle,
    artifacts: &[CalibrationArtifact; 2],
    acc: &Accum,
    metrics: &mut Metrics<'_>,
) -> Result<(), &'static str> {
    for (d, artifact) in artifacts.iter().enumerate() {
        let law = b.reference.laws[d]
            .as_ref()
            .ok_or("privacy_directional_sampler_missing")?;
        let (s, z, y) = (law.secrets, law.rows, law.outputs);
        let mut eval = vec![0.0; s * z];
        let mut calibration_n = 0u64;
        let direction = if d == 0 {
            Direction::ClientToServer
        } else {
            Direction::ServerToClient
        };
        // Each peer's binary-specific calibration validates BOTH directions;
        // evaluate only the actual sender's independently held-out units.
        for r in artifact
            .evaluation
            .iter()
            .filter(|r| r.scope.direction == direction)
        {
            let unit_reads = r.counts.iter().sum::<u64>();
            if unit_reads == 0 {
                return Err("heldout_empty_calibration_unit");
            }
            calibration_n += 1;
            for (bin, n) in r.counts.iter().enumerate() {
                let row = if b.reference.profile.liu_channel.is_some() {
                    usize::from(r.scope.class) * y + bin
                } else {
                    bin
                };
                let cell = usize::from(r.scope.class) * z + row;
                if *n > 0 && law.input_joint[cell] == 0.0 {
                    return Err("heldout_reference_zero_support");
                }
                eval[cell] += *n as f64 / unit_reads as f64;
            }
        }
        if calibration_n == 0 {
            return Err("heldout_direction_missing");
        }
        let joint_sz: Vec<f64> = eval.iter().map(|n| *n / calibration_n as f64).collect();
        let tv = joint_sz
            .iter()
            .zip(&law.input_joint)
            .map(|(a, b)| (a - b).abs())
            .sum::<f64>()
            / 2.0;
        let calibration_metric = metrics
            .plan
            .document
            .metrics
            .iter()
            .find(|m| m.metric == format!("calibration/d{d}"))
            .ok_or("privacy_preregistered_metric_missing")?;
        if calibration_metric.acceptance_limit
            > f64::from(artifact.maximum_evaluation_tv_millionths) / 1_000_000.0
        {
            return Err("calibration_frozen_tv_exceeds_receipt");
        }
        let calibration_cells = law.input_joint.iter().filter(|p| **p > 0.0).count();
        metrics.add(
            format!("calibration/d{d}"),
            calibration_n,
            tv,
            1.0,
            |alpha| {
                calibration_cells as f64 * radius(calibration_n, calibration_cells, alpha) / 2.0
            },
        )?;
        let mut minimum = calibration_n;
        let mut empirical = vec![0.0; z * y];
        for (row, counts) in acc.draws[d].iter().enumerate() {
            if !law.active_rows[row] {
                continue;
            }
            let n = counts.iter().sum::<u64>();
            minimum = minimum.min(n);
            if n == 0 {
                return Err("privacy_active_row_population_missing");
            }
            let mut discrepancy = 0.0_f64;
            for (output, count) in counts.iter().enumerate() {
                if *count == 0 && law.counts[row * y + output] > 0 {
                    return Err("privacy_positive_support_unobserved");
                }
                empirical[row * y + output] = *count as f64 / n as f64;
                discrepancy = discrepancy.max(
                    (empirical[row * y + output]
                        - law.counts[row * y + output] as f64 / law.denominator as f64)
                        .abs(),
                );
            }
            metrics.add(
                format!("sampler/d{d}/r{row}"),
                n,
                discrepancy,
                1.0,
                |alpha| radius(n, y, alpha),
            )?;
        }
        let mut joint = vec![0.0; s * y];
        let mut exact_joint = vec![0.0; s * y];
        let mut cost = 0.0;
        for secret in 0..s {
            for row in 0..z {
                for output in 0..y {
                    let mass = joint_sz[secret * z + row] * empirical[row * y + output];
                    joint[secret * y + output] += mass;
                    cost += mass * law.costs[row * y + output];
                    exact_joint[secret * y + output] += law.input_joint[secret * z + row]
                        * law.counts[row * y + output] as f64
                        / law.denominator as f64;
                }
            }
        }
        // Two independent populations: held-out UNITS (not correlated reads
        // within a labelled unit) and runtime K(Y|Z) sampler draws.
        // Coordinate union error propagates via total variation contraction.
        let l1 = |alpha| {
            ((calibration_cells + y) as f64 * radius(minimum, calibration_cells + z * y, alpha))
                .min(2.0)
        };
        let maximum = b
            .reference
            .profile
            .adaptive_channel
            .as_ref()
            .is_some_and(|a| a.objective.is_some());
        let objective = if maximum {
            "maximum_information"
        } else {
            "mean_mi"
        };
        // Structural zero outputs alone may be skipped by the maximum objective.
        for output in 0..y {
            let mass: f64 = (0..s).map(|secret| joint[secret * y + output]).sum();
            if maximum
                && mass == 0.0
                && (0..z).any(|row| law.active_rows[row] && law.counts[row * y + output] > 0)
            {
                return Err("maximum_information_unobserved_positive_output");
            }
        }
        metrics.add(
            format!("{objective}/d{d}"),
            minimum,
            information(&joint, s, y, maximum).max(information(&exact_joint, s, y, maximum)),
            (s as f64).log2(),
            |alpha| information_error(&joint, s, y, l1(alpha), maximum),
        )?;
        if let Some(a) = &b.reference.profile.adaptive_channel {
            let scale = law.costs.iter().copied().fold(0.0, f64::max);
            let name = format!("cost/d{d}");
            if scale > 0.0 {
                let m = metrics
                    .plan
                    .document
                    .metrics
                    .iter()
                    .find(|m| m.metric == name)
                    .ok_or("privacy_preregistered_metric_missing")?;
                if m.acceptance_limit > f64::from(a.cost_budget) {
                    return Err("adaptive_frozen_cost_exceeds_profile");
                }
            }
            metrics.add(name, minimum, cost.max(law.expected_cost), scale, |alpha| {
                scale * l1(alpha) / 2.0
            })?;
            if let Some(AdaptiveObjective::MaximumInformation {
                leakage_cap_millibits,
                ..
            }) = a.objective
            {
                let m = metrics
                    .plan
                    .document
                    .metrics
                    .iter()
                    .find(|m| m.metric == format!("maximum_information/d{d}"))
                    .ok_or("privacy_preregistered_metric_missing")?;
                if m.acceptance_limit > f64::from(leakage_cap_millibits) / 1000.0 {
                    return Err("adaptive_frozen_maximum_cap_exceeds_profile");
                }
            }
        } else {
            let l = b
                .reference
                .profile
                .liu_channel
                .as_ref()
                .ok_or("liu_profile_missing")?;
            for class in 0..s {
                let n = acc.input[d][class].iter().sum::<u64>();
                if n == 0 {
                    return Err("liu_class_population_missing");
                }
                let (mut left, mut right, mut w1) = (0u64, 0u64, 0.0);
                for bin in 0..y - 1 {
                    left += acc.input[d][class][bin];
                    right += acc.output[d][class][bin];
                    w1 += left.abs_diff(right) as f64 / n as f64 / (y - 1) as f64;
                }
                let name = format!("wasserstein/d{d}/c{class}");
                let m = metrics
                    .plan
                    .document
                    .metrics
                    .iter()
                    .find(|m| m.metric == name)
                    .ok_or("privacy_preregistered_metric_missing")?;
                if m.acceptance_limit > f64::from(l.distortion_microunits) / 1_000_000.0 {
                    return Err("liu_frozen_distortion_exceeds_profile");
                }
                let table = if d == 0 {
                    &l.client_to_server_counts
                } else {
                    &l.server_to_client_counts
                };
                let total = table[class].iter().sum::<u64>() as f64;
                let mut output = vec![0.0; y];
                for (bin, count) in table[class].iter().enumerate() {
                    for (action, p) in output.iter_mut().enumerate() {
                        *p += *count as f64 / total
                            * law.counts[(class * y + bin) * y + action] as f64
                            / law.denominator as f64;
                    }
                }
                let (mut left, mut right, mut exact_w1) = (0.0, 0.0, 0.0);
                for (bin, p) in output.iter().enumerate().take(y - 1) {
                    left += table[class][bin] as f64 / total;
                    right += p;
                    exact_w1 += (left - right).abs() / (y - 1) as f64;
                }
                metrics.add(name, n, w1.max(exact_w1), 1.0, |alpha| {
                    2.0 * radius(n, 2 * (y - 1), alpha)
                })?;
            }
        }
    }
    Ok(())
}

fn evaluate(
    work: Work,
    o: &Observation,
    plan: &VerifiedPlan,
) -> Result<(FullCriterionEvidence, Value), &'static str> {
    let b = bundle(&o.directions[0])?;
    if o.directions[0] != o.directions[1] {
        return Err("privacy_peer_bundle_disagreement");
    }
    if b.work != work
        || o.work != work
        || o.law_work != work
        || b.run_id != o.run_id
        || plan.document.work != work
        || plan.document.run_id != o.run_id
    {
        return Err("privacy_work_run_or_plan_mismatch");
    }
    // Revalidate generic design, even when called directly by an adapter test.
    plan.document.validate(work, &o.run_id, u64::MAX)?;
    if hash(&b.reference)? != plan.document.reference_sha256
        || hash(&b.split)? != plan.document.split_sha256
        || hash(&b.trials)? != plan.document.strata_sha256
        || b_workload(&b)? != plan.document.workload_sha256
    {
        return Err("privacy_frozen_reference_split_strata_or_workload_mismatch");
    }
    b.reference
        .profile
        .validate()
        .map_err(|_| "privacy_profile")?;
    let expected = ["adaptive_channel", "liu_channel", "cover_stream"]
        .iter()
        .filter(|name| {
            serde_json::to_value(&b.reference.profile)
                .ok()
                .is_some_and(|p| p.get(**name).is_some())
        })
        .count();
    if expected != 1
        || serde_json::to_value(&b.reference.profile)
            .map_err(|_| "privacy_profile")?
            .get(work.setting())
            .is_none()
    {
        return Err("privacy_wrong_consumer");
    }
    if work == Work::MinimumEntropyCoupling {
        if b.reference.laws.iter().any(Option::is_some) {
            return Err("mec_foreign_sampler");
        }
    } else {
        for d in 0..2 {
            law_profile(
                &b,
                d,
                b.reference.laws[d]
                    .as_ref()
                    .ok_or("privacy_directional_sampler_missing")?,
            )?;
        }
    }
    let c = calibration(&b, o)?;
    let peers = [
        load::<Peer>(b.peers[0].as_ref().ok_or("client_export_missing")?)?,
        load::<Peer>(b.peers[1].as_ref().ok_or("relay_export_missing")?)?,
    ];
    for (i, p) in peers.iter().enumerate() {
        let role = if i == 0 { "client" } else { "relay" };
        if p.schema != "aegis.privacy-peer-measurement"
            || p.version != 1
            || p.work != work
            || p.run_id != o.run_id
            || p.role != role
            || p.profile_sha256 != hash(&b.reference.profile)?
            || o.bindings.get(&format!("{role}_binary")) != Some(&p.binary_sha256)
            || o.bindings.get(&format!("{role}_config")) != Some(&p.config_sha256)
            || p.trials.len() != b.trials.len()
        {
            return Err("privacy_peer_identity_or_population");
        }
        for d in 0..2 {
            let expected = b.reference.laws[d].as_ref().map(hash).transpose()?;
            if p.sampler_law_sha256[d] != expected {
                return Err("privacy_peer_sampler_law_disagreement");
            }
        }
    }
    if b.trials.is_empty() || b.trials.len() > MAX_SAMPLES {
        return Err("privacy_trial_population_size");
    }
    let event_count = peers
        .iter()
        .flat_map(|p| &p.trials)
        .flat_map(|t| &t.directions)
        .try_fold(0usize, |n, t| {
            n.checked_add(t.draws.len())?
                .checked_add(t.records.len())?
                .checked_add(t.records.iter().map(|r| r.tokens.len()).sum::<usize>())
        });
    if event_count.is_none_or(|n| n > MAX_SAMPLES) {
        return Err("privacy_event_or_replay_cap");
    }
    let units: BTreeSet<_> = b.trials.iter().map(|t| t.unit_sha256.clone()).collect();
    if units.len() != b.trials.len()
        || units.iter().any(|u| !hash_valid(u))
        || b.split
            .runtime_units
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            != units
        || b.split.runtime_units.len() != units.len()
    {
        return Err("privacy_runtime_unit_population");
    }
    let mut population = Population {
        trials: BTreeMap::new(),
        started: b.trials.len() as u64,
        completed: 0,
        refused: 0,
        unfinished: 0,
        evaluated: 0,
    };
    let mut acc = Accum::new(&b);
    let mut classes = BTreeSet::new();
    let mut delivered = [0u64; 2];
    for (index, design) in b.trials.iter().enumerate() {
        let a = &peers[0].trials[index];
        let r = &peers[1].trials[index];
        if [a, r].iter().any(|t| {
            t.id != design.id
                || t.unit_sha256 != design.unit_sha256
                || t.observed_until_ns < plan.document.public_horizon_ns
        }) || a.outcome != r.outcome
            || population.trials.insert(design.id, a.outcome).is_some()
        {
            return Err("privacy_trial_identity_outcome_or_horizon");
        }
        let class = admission(&b, design, a, false)?;
        if admission(&b, design, r, true)? != class {
            return Err("liu_peer_class_disagreement");
        }
        classes.insert(class);
        for (d, delivered_bytes) in delivered.iter_mut().enumerate() {
            let (sender, receiver) = if d == 0 {
                (&a.directions[d], &r.directions[d])
            } else {
                (&r.directions[d], &a.directions[d])
            };
            records(&b, d, sender, receiver, a.outcome, class, &mut acc)?;
            *delivered_bytes = receiver
                .records
                .iter()
                .filter(|r| r.stage == Stage::Authenticated && r.kind == Kind::Data)
                .try_fold(*delivered_bytes, |n, r| n.checked_add(r.data_bytes as u64))
                .ok_or("privacy_application_byte_overflow")?;
        }
        match a.outcome {
            TrialOutcome::Complete => population.completed += 1,
            TrialOutcome::Refused => population.refused += 1,
            TrialOutcome::Unfinished => population.unfinished += 1,
        }
        population.evaluated += 1;
    }
    if delivered != [o.relay_received_bytes, o.client_received_bytes]
        || o.client_sent_bytes != delivered[0]
        || o.relay_sent_bytes != delivered[1]
    {
        return Err("privacy_independent_application_byte_mismatch");
    }
    let mut metrics = Metrics {
        plan,
        results: Vec::new(),
    };
    if let Some(c) = c {
        sampler_metrics(&b, &c, &acc, &mut metrics)?;
    }
    if let Some(s) = &b.reference.profile.liu_channel {
        if classes != (0..s.class_weights.len()).collect() {
            return Err("liu_class_trial_population_incomplete");
        }
    }
    if let Some(s) = &b.reference.profile.cover_stream {
        let weights = s
            .conditional_model
            .as_ref()
            .map_or_else(|| vec![s.weights.clone()], |m| m.state_weights.clone());
        for d in 0..2 {
            for (state, w) in weights.iter().enumerate() {
                for (label, table) in [("codec", &acc.codec), ("emitted", &acc.emitted)] {
                    let counts = &table[d][state];
                    let n = counts.iter().sum::<u64>();
                    if n == 0 {
                        return Err("mec_conditional_state_population_missing");
                    }
                    let total = w.iter().sum::<u64>() as f64;
                    let discrepancy = counts
                        .iter()
                        .zip(w)
                        .map(|(n, w)| (*n as f64 / n_sum(counts) - *w as f64 / total).abs())
                        .fold(0.0, f64::max);
                    metrics.add(
                        format!("conditional_{label}/d{d}/s{state}"),
                        n,
                        discrepancy,
                        1.0,
                        |alpha| radius(n, w.len(), alpha),
                    )?;
                }
            }
        }
    }
    if metrics.results.len() != plan.document.metrics.len() {
        return Err("privacy_foreign_or_unevaluated_metric");
    }
    let report = serde_json::json!({"scope":"approximate_greedy_coupling_entropy_not_cover_law",
        "codec_steps_including_failed_prefixes":acc.entropy_steps,
        "mean_joint_entropy_bits":if acc.entropy_steps==0 {0.0}else{acc.entropy_sum/acc.entropy_steps as f64},
        "mean_marginal_lower_bound_bits":if acc.entropy_steps==0 {0.0}else{acc.entropy_lower_sum/acc.entropy_steps as f64},
        "mean_excess_over_marginal_lower_bound_bits":if acc.entropy_steps==0 {0.0}else{(acc.entropy_sum-acc.entropy_lower_sum).max(0.0)/acc.entropy_steps as f64},
        "optimality_proven":false,"ideal_otp_claim":false});
    Ok((
        FullCriterionEvidence {
            work,
            run_id: o.run_id.clone(),
            preregistration_sha256: plan.sha256.clone(),
            population,
            precision: metrics.results,
        },
        report,
    ))
}
fn n_sum(counts: &[u64]) -> f64 {
    counts.iter().sum::<u64>() as f64
}
pub(crate) fn full(
    work: Work,
    o: &Observation,
    plan: &VerifiedPlan,
) -> Result<FullCriterionEvidence, &'static str> {
    evaluate(work, o, plan).map(|(e, _)| e)
}
pub(crate) fn entropy_report(o: &Observation, plan: &VerifiedPlan) -> Result<Value, &'static str> {
    evaluate(Work::MinimumEntropyCoupling, o, plan).map(|(_, r)| r)
}

#[cfg(all(test, unix))]
pub(crate) fn frozen_hashes(value: &Value) -> [String; 4] {
    let b: Bundle = serde_json::from_value(value.clone()).unwrap();
    [
        hash(&b.workload).unwrap(),
        hash(&b.reference).unwrap(),
        hash(&b.split).unwrap(),
        hash(&b.trials).unwrap(),
    ]
}

#[cfg(test)]
#[test]
fn maximum_information_is_worst_entropy_reduction_not_mean_mi_or_maximal_leakage() {
    let joint = [0.5, 0.0, 0.25, 0.25];
    assert!((information(&joint, 2, 2, false) - 0.31127812445913283).abs() < 1e-12);
    assert!((information(&joint, 2, 2, true) - 1.0).abs() < 1e-12);
    assert!(
        information_error(&joint, 2, 2, 0.01, true) > information_error(&joint, 2, 2, 0.0001, true)
    );
    let rare = [0.5, 0.0, 0.5 - 1e-14, 1e-14];
    assert!((information(&rare, 2, 2, true) - 1.0).abs() < 1e-12);
    assert_eq!(information_error(&rare, 2, 2, 1e-12, true), 1.0);
}

#[test]
fn trivial_limits_widths_and_effects_cannot_create_synthetic_pass() {
    for name in [
        "sampler/d0/r0",
        "mean_mi/d0",
        "conditional_codec/d0/s0",
        "conditional_emitted/d0/s0",
    ] {
        for mutation in 0..5 {
            let mut plan = super::super::preregistration::test_plan();
            plan.document.metrics = vec![serde_json::from_value(serde_json::json!({
                "metric":name,"sample_unit":sample_unit(name),"planned_samples":1000000,
                "max_half_width":0.2,"acceptance_limit":0.25,"effect_size":0.5,
                "alpha":0.05,"power":0.9,"method":METHOD
            }))
            .unwrap()];
            let metric = &mut plan.document.metrics[0];
            match mutation {
                1 => metric.acceptance_limit = 1e9,
                2 => metric.acceptance_limit = 1.0,
                3 => metric.max_half_width = 0.26,
                4 => metric.effect_size = 1e9,
                _ => (),
            }
            let result = Metrics {
                plan: &plan,
                results: vec![],
            }
            .add(name.into(), 1000000, 0.0, 1.0, |_| 0.01);
            if mutation == 0 {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err("privacy_trivial_preregistered_bounds"));
            }
        }
    }
}
