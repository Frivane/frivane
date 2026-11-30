//! Privacy release admission. A plugin sum-error, a witness score, or a
//! matching ClientHello is not admission. The receipt binds one binary, one
//! profile, one backend and one Chrome reference, and it requires TLS/H2 plus
//! post-handshake equality within limits declared before evaluation.
use crate::client_hello_family::ClientHelloFamily;
use crate::privacy_detector_eval::{evaluate, FrozenDetector, TrialRecord};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    PluginErrorWithoutHeldOutDetector,
    HeldOutEvaluationRefused,
    LimitsNotPredeclared,
    LimitsDeclaredAfterEvaluation,
    PopulationClaim,
    ReleaseBindingIncomplete,
    PluginReferenceMismatch,
    MatchingClientHelloIsNotFullChromeParity,
    TlsH2Mismatch,
    H3EvidenceIncomplete,
    H3HandshakeMismatch,
    H3CollectorNotQualified,
    PostHandshakeMismatch,
    ChromeReferenceIsNotALiveCapture,
    DetectorOutsideDeclaredLimits,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PluginErrorWithoutHeldOutDetector => {
                "plugin error without a held-out detector cannot pass the release gate"
            }
            Self::HeldOutEvaluationRefused => "held-out detector evaluation refused",
            Self::LimitsNotPredeclared => {
                "release limits must be predeclared and cannot drop the observation floor"
            }
            Self::LimitsDeclaredAfterEvaluation => {
                "release limits were not declared before the evaluation captures"
            }
            Self::PopulationClaim => "a population guarantee cannot pass the release gate",
            Self::ReleaseBindingIncomplete => {
                "release evidence is missing the binary, profile, backend or chrome binding"
            }
            Self::PluginReferenceMismatch => {
                "supplied plugin error does not match the held-out numerical reference"
            }
            Self::MatchingClientHelloIsNotFullChromeParity => {
                "matching client hello with distinct data bursts is not full chrome parity"
            }
            Self::TlsH2Mismatch => "tls or http/2 handshake does not match the chrome reference",
            Self::H3EvidenceIncomplete => "quic/h3 parity needs a bound decoded client control, settings and qpack witness plus transport parameters",
            Self::H3HandshakeMismatch => "quic transport parameters or http/3 client streams do not match the chrome reference",
            Self::H3CollectorNotQualified => "http/3 decoded client witness is not yet independently verified by the collector",
            Self::PostHandshakeMismatch => {
                "post-handshake behavior does not match the chrome reference"
            }
            Self::ChromeReferenceIsNotALiveCapture => {
                "a repository chrome fixture is not a live chrome capture"
            }
            Self::DetectorOutsideDeclaredLimits => {
                "held-out detector error is outside the predeclared limits"
            }
        })
    }
}

impl std::error::Error for Refusal {}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclaredLimits {
    pub declared_unix_ms: u64,
    pub max_empirical_fpr: f64,
    pub max_empirical_fnr: f64,
    pub min_observations_per_hypothesis: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChromeReferenceKind {
    LiveNamespaceCapture,
    RepositoryFixture,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandshakeObservation {
    /// Raw ClientHello hash. It is provenance only: Chrome changes it every
    /// connection, so admission compares `client_hello` instead.
    pub client_hello_sha256: String,
    pub client_hello: ClientHelloFamily,
    pub alpn: String,
    pub h2_preface_sha256: String,
    pub h2_settings_sha256: String,
    /// First connection-level WINDOW_UPDATE increment. Zero means none was seen.
    pub h2_window_update_increment: u32,
    pub headers_priority_weight: u16,
    /// First HEADERS priority: the exclusive bit and the 31-bit dependency.
    pub h2_headers_priority_exclusive: bool,
    pub h2_headers_priority_dependency: u32,
    /// Client PINGs that are not ACK. The payload is not hashed.
    pub h2_client_pings: u16,
    /// None until a decoded client-side H3 witness is bound to this pcap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_h3: Option<QuicH3Observation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QuicH3Observation {
    /// QUIC ClientHello transport-parameters extension body, not merely ID 57.
    pub transport_parameters_sha256: String,
    /// Decoded client H3 control stream (including stream type and frames).
    pub control_stream_sha256: String,
    /// Decoded client SETTINGS frame, independently of other control frames.
    pub settings_frame_sha256: String,
    /// Exact decoded client QPACK stream bytes; SHA-256 of empty bytes when absent.
    pub qpack_encoder_stream_sha256: String,
    pub qpack_decoder_stream_sha256: String,
    /// Hashes bind the decoded witness to one captured connection.
    pub capture_sha256: String,
    pub client_dcid_sha256: String,
    pub decoded_witness_sha256: String,
    pub source: QuicH3Source,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum QuicH3Source {
    DecodedClientWitness,
}

impl QuicH3Observation {
    fn bounded(&self) -> bool {
        [
            &self.transport_parameters_sha256,
            &self.control_stream_sha256,
            &self.settings_frame_sha256,
            &self.qpack_encoder_stream_sha256,
            &self.qpack_decoder_stream_sha256,
            &self.capture_sha256,
            &self.client_dcid_sha256,
            &self.decoded_witness_sha256,
        ]
        .into_iter()
        .all(|digest| hash_string(digest))
    }

    fn wire_matches(&self, other: &Self) -> bool {
        self.transport_parameters_sha256 == other.transport_parameters_sha256
            && self.control_stream_sha256 == other.control_stream_sha256
            && self.settings_frame_sha256 == other.settings_frame_sha256
            && self.qpack_encoder_stream_sha256 == other.qpack_encoder_stream_sha256
            && self.qpack_decoder_stream_sha256 == other.qpack_decoder_stream_sha256
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PostHandshakeObservation {
    pub bursts: u64,
    pub direction_prefix: u64,
    pub duration_us: u64,
    pub max_iat_us: u64,
    pub selected_wire_frame_bytes: u64,
    pub termination: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireObservation {
    pub handshake: HandshakeObservation,
    pub post_handshake: PostHandshakeObservation,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChromeReference {
    pub kind: ChromeReferenceKind,
    pub live_chrome_capture: bool,
    pub capture_sha256: String,
    pub profile_name: String,
    pub observation: WireObservation,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrivacyReleaseEvidence {
    pub binary_sha256: String,
    pub profile_sha256: String,
    pub backend_id: String,
    pub chrome_reference: ChromeReference,
    pub candidate: WireObservation,
    pub plugin_minimum_sum_error: Option<f64>,
    pub detector: Option<FrozenDetector>,
    pub trials: Vec<TrialRecord>,
    pub asserts_population_guarantee: bool,
}

#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Receipt {
    pub artifact_schema: &'static str,
    pub admitted: bool,
    pub binary_sha256: String,
    pub profile_sha256: String,
    pub backend_id: String,
    pub chrome_reference_sha256: String,
    pub chrome_reference_kind: ChromeReferenceKind,
    pub live_chrome_capture: bool,
    pub full_chrome_parity: bool,
    pub tls_h2_matches_reference: bool,
    pub post_handshake_matches_reference: bool,
    pub empirical_false_positive_rate: f64,
    pub empirical_false_negative_rate: f64,
    pub empirical_total_variation: Option<f64>,
    pub empirical_kl_h0_to_h1_nats: Option<f64>,
    pub empirical_kl_h1_to_h0_nats: Option<f64>,
    pub plugin_minimum_sum_error_reference: Option<f64>,
    pub plugin_error_is_detector_error: bool,
    pub declared_max_empirical_fpr: f64,
    pub declared_max_empirical_fnr: f64,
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
    pub thresholds_adjusted_to_result: bool,
}

pub(crate) fn measurement_artifact_refusal(reason: &'static str) -> serde_json::Value {
    serde_json::json!({
        "admitted": false,
        "full_chrome_parity": false,
        "population_false_positive_rate": "unknown",
        "population_false_negative_rate": "unknown",
        "population_total_variation": "unknown",
        "population_kl": "unknown",
        "real_network_claim": false,
        "reason": reason,
    })
}

pub(super) fn hash_string(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn alpn_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 16
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'/' || byte == b'.')
}

fn is_h3_alpn(value: &str) -> bool {
    value == "h3" || value.starts_with("h3-")
}

fn is_h3_handshake(handshake: &HandshakeObservation) -> bool {
    is_h3_alpn(&handshake.alpn)
        || handshake
            .client_hello
            .alpn
            .iter()
            .any(|value| is_h3_alpn(value))
}

pub(super) fn handshake_bound(handshake: &HandshakeObservation) -> bool {
    hash_string(&handshake.client_hello_sha256)
        && handshake.client_hello.bounded()
        && alpn_token(&handshake.alpn)
        && if is_h3_handshake(handshake) {
            handshake
                .quic_h3
                .as_ref()
                .is_some_and(QuicH3Observation::bounded)
        } else {
            hash_string(&handshake.h2_preface_sha256)
                && hash_string(&handshake.h2_settings_sha256)
                && handshake.quic_h3.is_none()
        }
}

pub(super) fn tls_handshake_matches(
    reference: &HandshakeObservation,
    candidate: &HandshakeObservation,
) -> bool {
    if reference.client_hello != candidate.client_hello || reference.alpn != candidate.alpn {
        return false;
    }
    if is_h3_handshake(reference) {
        return reference
            .quic_h3
            .as_ref()
            .zip(candidate.quic_h3.as_ref())
            .is_some_and(|(left, right)| left.wire_matches(right));
    }
    reference.h2_preface_sha256 == candidate.h2_preface_sha256
        && reference.h2_settings_sha256 == candidate.h2_settings_sha256
        && reference.h2_window_update_increment == candidate.h2_window_update_increment
        && reference.headers_priority_weight == candidate.headers_priority_weight
        && reference.h2_headers_priority_exclusive == candidate.h2_headers_priority_exclusive
        && reference.h2_headers_priority_dependency == candidate.h2_headers_priority_dependency
        && reference.h2_client_pings == candidate.h2_client_pings
}

fn client_hello_report(
    reference: &HandshakeObservation,
    candidate: &HandshakeObservation,
) -> serde_json::Value {
    let diff = reference.client_hello.diff(&candidate.client_hello);
    let mut handshake = diff;
    if reference.alpn != candidate.alpn {
        handshake.push("alpn");
    }
    if reference.h2_preface_sha256 != candidate.h2_preface_sha256 {
        handshake.push("h2_preface");
    }
    if reference.h2_settings_sha256 != candidate.h2_settings_sha256 {
        handshake.push("h2_settings");
    }
    if reference.h2_window_update_increment != candidate.h2_window_update_increment {
        handshake.push("h2_window_update");
    }
    if reference.headers_priority_weight != candidate.headers_priority_weight {
        handshake.push("headers_priority_weight");
    }
    if reference.h2_headers_priority_exclusive != candidate.h2_headers_priority_exclusive {
        handshake.push("h2_headers_priority_exclusive");
    }
    if reference.h2_headers_priority_dependency != candidate.h2_headers_priority_dependency {
        handshake.push("h2_headers_priority_dependency");
    }
    if reference.h2_client_pings != candidate.h2_client_pings {
        handshake.push("h2_client_pings");
    }
    if is_h3_handshake(reference) && reference.quic_h3 != candidate.quic_h3 {
        handshake.push("quic_h3_decoded_client_witness");
    }
    serde_json::json!({
        "raw_sha256_equal": reference.client_hello_sha256 == candidate.client_hello_sha256,
        "family_equal": reference.client_hello == candidate.client_hello,
        "diff": handshake,
        "reference_ja4": reference.client_hello.ja4,
        "candidate_ja4": candidate.client_hello.ja4,
    })
}

fn limits_are_predeclared(limits: &DeclaredLimits) -> bool {
    limits.declared_unix_ms > 0
        && limits.min_observations_per_hypothesis >= 2
        && limits.max_empirical_fpr.is_finite()
        && limits.max_empirical_fnr.is_finite()
        && (0.0..1.0).contains(&limits.max_empirical_fpr)
        && (0.0..1.0).contains(&limits.max_empirical_fnr)
}

fn binding_complete(evidence: &PrivacyReleaseEvidence) -> bool {
    let reference = &evidence.chrome_reference;
    let kind_matches_liveness = match reference.kind {
        ChromeReferenceKind::LiveNamespaceCapture => reference.live_chrome_capture,
        ChromeReferenceKind::RepositoryFixture => !reference.live_chrome_capture,
    };
    hash_string(&evidence.binary_sha256)
        && hash_string(&evidence.profile_sha256)
        && hash_string(&reference.capture_sha256)
        && identifier(&evidence.backend_id)
        && reference.profile_name == "aegis-chrome-profile"
        && kind_matches_liveness
        && handshake_bound(&reference.observation.handshake)
        && handshake_bound(&evidence.candidate.handshake)
}

fn plugin_reference_matches(supplied: Option<f64>, computed: Option<f64>) -> bool {
    match (supplied, computed) {
        (None, _) => true,
        (Some(supplied), Some(computed)) => {
            supplied.is_finite() && (supplied - computed).abs() <= 1e-9
        }
        (Some(_), None) => false,
    }
}

pub(crate) fn admit(
    evidence: &PrivacyReleaseEvidence,
    limits: &DeclaredLimits,
) -> Result<Receipt, Refusal> {
    let Some(detector) = evidence.detector.as_ref() else {
        return Err(Refusal::PluginErrorWithoutHeldOutDetector);
    };
    if evidence.trials.is_empty() {
        return Err(Refusal::PluginErrorWithoutHeldOutDetector);
    }
    if evidence.asserts_population_guarantee {
        return Err(Refusal::PopulationClaim);
    }
    if !limits_are_predeclared(limits) {
        return Err(Refusal::LimitsNotPredeclared);
    }
    let report =
        evaluate(detector, &evidence.trials).map_err(|_| Refusal::HeldOutEvaluationRefused)?;
    if !report.held_out_detector_evaluated
        || report.decision_rule_refit_on_evaluation
        || report.plugin_error_is_detector_error
        || report.thresholds_adjusted_to_result
        || report.real_network_claim
        || report.population_false_positive_rate != "unknown"
        || report.population_false_negative_rate != "unknown"
        || report.population_total_variation != "unknown"
        || report.population_kl != "unknown"
        || report.population_distance_established
        || report.whole_flow_privacy_guarantee
        || report.awgn_or_square_root_guarantee
    {
        return Err(Refusal::PluginErrorWithoutHeldOutDetector);
    }
    if !plugin_reference_matches(
        evidence.plugin_minimum_sum_error,
        report.plugin_minimum_sum_error_reference,
    ) {
        return Err(Refusal::PluginReferenceMismatch);
    }
    let reference_h3 = &evidence.chrome_reference.observation.handshake;
    let candidate_h3 = &evidence.candidate.handshake;
    if is_h3_handshake(reference_h3) || is_h3_handshake(candidate_h3) {
        let (Some(reference), Some(candidate)) = (&reference_h3.quic_h3, &candidate_h3.quic_h3)
        else {
            return Err(Refusal::H3EvidenceIncomplete);
        };
        if !reference.bounded()
            || !candidate.bounded()
            || reference.capture_sha256 != evidence.chrome_reference.capture_sha256
        {
            return Err(Refusal::H3EvidenceIncomplete);
        }
        if !reference.wire_matches(candidate) {
            return Err(Refusal::H3HandshakeMismatch);
        }
        // The current pcap collector decrypts QUIC Initial, but it cannot
        // verify H3 one-RTT control/QPACK streams. Supplied hashes alone may
        // describe synthetic input, so no H3 release receipt is issued yet.
        return Err(Refusal::H3CollectorNotQualified);
    }
    if !binding_complete(evidence) {
        return Err(Refusal::ReleaseBindingIncomplete);
    }
    let reference = &evidence.chrome_reference.observation;
    let candidate = &evidence.candidate;
    // Family equality, not the raw ClientHello hash. Two Chrome connections
    // do not repeat random, session id, key-share bytes, GREASE, or extension order.
    if reference.handshake.client_hello == candidate.handshake.client_hello
        && reference.post_handshake.bursts != candidate.post_handshake.bursts
    {
        return Err(Refusal::MatchingClientHelloIsNotFullChromeParity);
    }
    if !tls_handshake_matches(&reference.handshake, &candidate.handshake) {
        return Err(Refusal::TlsH2Mismatch);
    }
    if reference.post_handshake != candidate.post_handshake {
        return Err(Refusal::PostHandshakeMismatch);
    }
    if evidence.chrome_reference.kind != ChromeReferenceKind::LiveNamespaceCapture
        || !evidence.chrome_reference.live_chrome_capture
    {
        return Err(Refusal::ChromeReferenceIsNotALiveCapture);
    }
    if limits.declared_unix_ms >= report.earliest_evaluation_capture_started_unix_ms {
        return Err(Refusal::LimitsDeclaredAfterEvaluation);
    }
    let (Some(fpr), Some(fnr)) = (
        report.empirical_false_positive_rate,
        report.empirical_false_negative_rate,
    ) else {
        return Err(Refusal::DetectorOutsideDeclaredLimits);
    };
    if (report.observations_by_hypothesis[0] as u64) < limits.min_observations_per_hypothesis
        || (report.observations_by_hypothesis[1] as u64) < limits.min_observations_per_hypothesis
        || fpr > limits.max_empirical_fpr
        || fnr > limits.max_empirical_fnr
    {
        return Err(Refusal::DetectorOutsideDeclaredLimits);
    }
    Ok(Receipt {
        artifact_schema: "aegis_privacy_release_receipt_v1",
        admitted: true,
        binary_sha256: evidence.binary_sha256.clone(),
        profile_sha256: evidence.profile_sha256.clone(),
        backend_id: evidence.backend_id.clone(),
        chrome_reference_sha256: evidence.chrome_reference.capture_sha256.clone(),
        chrome_reference_kind: evidence.chrome_reference.kind,
        live_chrome_capture: true,
        full_chrome_parity: true,
        tls_h2_matches_reference: true,
        post_handshake_matches_reference: true,
        empirical_false_positive_rate: fpr,
        empirical_false_negative_rate: fnr,
        empirical_total_variation: report.binary_hypothesis.empirical_total_variation,
        empirical_kl_h0_to_h1_nats: report.binary_hypothesis.kl_h0_to_h1.empirical_nats,
        empirical_kl_h1_to_h0_nats: report.binary_hypothesis.kl_h1_to_h0.empirical_nats,
        plugin_minimum_sum_error_reference: report.plugin_minimum_sum_error_reference,
        plugin_error_is_detector_error: false,
        declared_max_empirical_fpr: limits.max_empirical_fpr,
        declared_max_empirical_fnr: limits.max_empirical_fnr,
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
        thresholds_adjusted_to_result: false,
    })
}

pub(super) fn sha256_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let mut file = std::fs::File::open(path)?;
    let length = file.metadata()?.len();
    if !file.metadata()?.is_file() || length == 0 || length > 1_073_741_824 {
        return Err("release binary must be a regular file of at most 1 GiB".into());
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    let mut read = 0_u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > length {
            return Err("release binary changed while reading".into());
        }
        hasher.update(&buffer[..n]);
    }
    if read != length {
        return Err("release binary changed while reading".into());
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn run(
    input: &Path,
    binary: &Path,
    output: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    const MAX_INPUT: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err("release gate input exceeds 16 MiB".into());
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        evidence: PrivacyReleaseEvidence,
        limits: DeclaredLimits,
    }
    let input: Input = serde_json::from_slice(&bytes)?;
    if sha256_file(binary)? != input.evidence.binary_sha256 {
        return Err("release binary hash does not match the evidence binding".into());
    }
    let decision = admit(&input.evidence, &input.limits);
    let client_hello = client_hello_report(
        &input.evidence.chrome_reference.observation.handshake,
        &input.evidence.candidate.handshake,
    );
    let body = match &decision {
        Ok(receipt) => serde_json::json!({
            "decision": "admitted",
            "receipt": receipt,
            "refusal": null,
            "client_hello": client_hello,
        }),
        Err(refusal) => serde_json::json!({
            "decision": "refused",
            "receipt": null,
            "refusal": refusal.to_string(),
            "client_hello": client_hello,
        }),
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.open(output)?;
    serde_json::to_writer_pretty(&mut output, &body)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    decision.map(|_| ()).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::path::Path;

    fn hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn limits() -> DeclaredLimits {
        DeclaredLimits {
            declared_unix_ms: 250,
            max_empirical_fpr: 0.5,
            max_empirical_fnr: 0.5,
            min_observations_per_hypothesis: 2,
        }
    }

    fn observation(bursts: u64, hello: u8) -> WireObservation {
        WireObservation {
            handshake: HandshakeObservation {
                client_hello_sha256: hex(hello),
                client_hello: ClientHelloFamily::unobserved(),
                alpn: "h2".into(),
                h2_preface_sha256: hex(2),
                h2_settings_sha256: hex(3),
                h2_window_update_increment: 15_663_105,
                headers_priority_weight: 219,
                h2_headers_priority_exclusive: false,
                h2_headers_priority_dependency: 0,
                h2_client_pings: 0,
                quic_h3: None,
            },
            post_handshake: PostHandshakeObservation {
                bursts,
                direction_prefix: 6,
                duration_us: 1000,
                max_iat_us: 100,
                selected_wire_frame_bytes: 500,
                termination: 1,
            },
        }
    }

    fn evidence(
        detector: Option<FrozenDetector>,
        trials: Vec<TrialRecord>,
        bursts: u64,
    ) -> PrivacyReleaseEvidence {
        let wire = observation(bursts, 1);
        PrivacyReleaseEvidence {
            binary_sha256: hex(9),
            profile_sha256: hex(8),
            backend_id: "secure-h2".into(),
            chrome_reference: ChromeReference {
                kind: ChromeReferenceKind::LiveNamespaceCapture,
                live_chrome_capture: true,
                capture_sha256: hex(7),
                profile_name: "aegis-chrome-profile".into(),
                observation: wire.clone(),
            },
            candidate: wire,
            plugin_minimum_sum_error: None,
            detector,
            trials,
            asserts_population_guarantee: false,
        }
    }

    #[test]
    fn plugin_error_without_held_out_detector_cannot_pass_release_gate() {
        let mut evidence = evidence(None, Vec::new(), 2);
        evidence.plugin_minimum_sum_error = Some(0.0);
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::PluginErrorWithoutHeldOutDetector)
        );
        let (detector, _trials) = crate::privacy_detector_eval::tests::matched_detector();
        evidence.detector = Some(detector);
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::PluginErrorWithoutHeldOutDetector)
        );
    }

    #[test]
    fn held_out_detector_without_release_binding_cannot_pass() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.binary_sha256 = "not-a-sha256".into();
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::ReleaseBindingIncomplete)
        );
    }

    #[test]
    fn h3_without_decoded_control_and_transport_evidence_is_refused() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.chrome_reference.observation.handshake.alpn = "h3".into();
        evidence.candidate.handshake.alpn = "h3".into();
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::H3EvidenceIncomplete)
        );
    }

    #[test]
    fn h3_offer_cannot_hide_behind_an_h2_observation_label() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence
            .chrome_reference
            .observation
            .handshake
            .client_hello
            .alpn = vec!["h3-29".into()];
        evidence.candidate.handshake.client_hello.alpn = vec!["h3-29".into()];
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::H3EvidenceIncomplete)
        );
    }

    fn decoded_h3(byte: u8) -> QuicH3Observation {
        QuicH3Observation {
            transport_parameters_sha256: hex(byte),
            control_stream_sha256: hex(2),
            settings_frame_sha256: hex(3),
            qpack_encoder_stream_sha256: hex(4),
            qpack_decoder_stream_sha256: hex(5),
            capture_sha256: hex(7),
            client_dcid_sha256: hex(8),
            decoded_witness_sha256: hex(9),
            source: QuicH3Source::DecodedClientWitness,
        }
    }

    #[test]
    fn h3_witness_must_be_bounded_and_bound_to_reference_capture() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.chrome_reference.observation.handshake.alpn = "h3".into();
        evidence.candidate.handshake.alpn = "h3".into();
        let witness = decoded_h3(1);
        evidence.chrome_reference.observation.handshake.quic_h3 = Some(witness.clone());
        evidence.candidate.handshake.quic_h3 = Some(witness);
        evidence
            .chrome_reference
            .observation
            .handshake
            .quic_h3
            .as_mut()
            .unwrap()
            .capture_sha256 = hex(6);
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::H3EvidenceIncomplete)
        );
        evidence
            .chrome_reference
            .observation
            .handshake
            .quic_h3
            .as_mut()
            .unwrap()
            .capture_sha256 = hex(7);
        evidence
            .candidate
            .handshake
            .quic_h3
            .as_mut()
            .unwrap()
            .settings_frame_sha256 = "invalid".into();
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::H3EvidenceIncomplete)
        );
    }

    #[test]
    fn h3_transport_and_decoded_stream_differences_refuse_parity() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.chrome_reference.observation.handshake.alpn = "h3".into();
        evidence.candidate.handshake.alpn = "h3".into();
        evidence.chrome_reference.observation.handshake.quic_h3 = Some(decoded_h3(1));
        evidence.candidate.handshake.quic_h3 = Some(decoded_h3(2));
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::H3HandshakeMismatch)
        );
        evidence
            .candidate
            .handshake
            .quic_h3
            .as_mut()
            .unwrap()
            .transport_parameters_sha256 = hex(1);
        evidence
            .candidate
            .handshake
            .quic_h3
            .as_mut()
            .unwrap()
            .qpack_decoder_stream_sha256 = hex(10);
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::H3HandshakeMismatch)
        );
    }

    #[test]
    fn matching_supplied_h3_hashes_do_not_admit_without_a_qualified_collector() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.chrome_reference.observation.handshake.alpn = "h3".into();
        evidence.candidate.handshake.alpn = "h3".into();
        evidence.chrome_reference.observation.handshake.quic_h3 = Some(decoded_h3(1));
        evidence.candidate.handshake.quic_h3 = Some(decoded_h3(1));
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::H3CollectorNotQualified)
        );
    }

    #[test]
    fn gate_refuses_a_lowered_observation_floor() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let evidence = evidence(Some(detector), trials, 2);
        let mut lowered = limits();
        lowered.min_observations_per_hypothesis = 1;
        assert_eq!(
            admit(&evidence, &lowered),
            Err(Refusal::LimitsNotPredeclared)
        );
        let mut open = limits();
        open.max_empirical_fpr = 1.0;
        assert_eq!(admit(&evidence, &open), Err(Refusal::LimitsNotPredeclared));
    }

    #[test]
    fn matching_client_hello_with_distinct_data_bursts_is_not_full_chrome_parity() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        let (first, second) = crate::client_hello_family::two_chrome_handshakes();
        let left =
            ClientHelloFamily::from_handshake(&first, crate::client_hello_family::Transport::Tcp)
                .unwrap();
        let right =
            ClientHelloFamily::from_handshake(&second, crate::client_hello_family::Transport::Tcp)
                .unwrap();
        assert_eq!(left, right);
        evidence.chrome_reference.observation.handshake.client_hello = left;
        evidence.candidate.handshake.client_hello = right;
        evidence
            .chrome_reference
            .observation
            .handshake
            .client_hello_sha256 = format!("{:x}", Sha256::digest(&first));
        evidence.candidate.handshake.client_hello_sha256 = format!("{:x}", Sha256::digest(&second));
        assert_ne!(
            evidence
                .chrome_reference
                .observation
                .handshake
                .client_hello_sha256,
            evidence.candidate.handshake.client_hello_sha256
        );
        evidence.candidate.post_handshake.bursts = 6;
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::MatchingClientHelloIsNotFullChromeParity)
        );
    }

    #[test]
    fn raw_client_hello_mismatch_is_not_a_tls_refusal_when_the_family_matches() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        let (first, second) = crate::client_hello_family::two_chrome_handshakes();
        evidence.chrome_reference.observation.handshake.client_hello =
            ClientHelloFamily::from_handshake(&first, crate::client_hello_family::Transport::Tcp)
                .unwrap();
        evidence.candidate.handshake.client_hello =
            ClientHelloFamily::from_handshake(&second, crate::client_hello_family::Transport::Tcp)
                .unwrap();
        evidence
            .chrome_reference
            .observation
            .handshake
            .client_hello_sha256 = format!("{:x}", Sha256::digest(&first));
        evidence.candidate.handshake.client_hello_sha256 = format!("{:x}", Sha256::digest(&second));
        evidence.plugin_minimum_sum_error = Some(0.5);
        let receipt = admit(&evidence, &limits()).unwrap();
        assert!(receipt.admitted);
        assert!(receipt.tls_h2_matches_reference);
        let changed = crate::client_hello_family::chrome_handshake_without_aes_128();
        evidence.candidate.handshake.client_hello =
            ClientHelloFamily::from_handshake(&changed, crate::client_hello_family::Transport::Tcp)
                .unwrap();
        evidence.candidate.handshake.client_hello_sha256 =
            format!("{:x}", Sha256::digest(&changed));
        assert_eq!(admit(&evidence, &limits()), Err(Refusal::TlsH2Mismatch));
        let report = client_hello_report(
            &evidence.chrome_reference.observation.handshake,
            &evidence.candidate.handshake,
        );
        let diff = report["diff"].as_array().unwrap();
        assert!(diff.iter().any(|field| field == "cipher_suites"));
        assert!(diff.iter().any(|field| field == "ja4"));
        assert_eq!(report["raw_sha256_equal"], false);
        assert_eq!(report["family_equal"], false);
    }

    #[test]
    fn handshake_fields_beyond_client_hello_are_required() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.candidate.handshake.h2_settings_sha256 = hex(4);
        assert_eq!(admit(&evidence, &limits()), Err(Refusal::TlsH2Mismatch));
        evidence.candidate.handshake.h2_settings_sha256 = hex(3);
        evidence.candidate.handshake.alpn = "http/1.1".into();
        assert_eq!(admit(&evidence, &limits()), Err(Refusal::TlsH2Mismatch));
        evidence.candidate.handshake.alpn = "h2".into();
        evidence.candidate.handshake.h2_window_update_increment = 1;
        assert_eq!(admit(&evidence, &limits()), Err(Refusal::TlsH2Mismatch));
        let report = client_hello_report(
            &evidence.chrome_reference.observation.handshake,
            &evidence.candidate.handshake,
        );
        assert!(report["diff"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "h2_window_update"));
        evidence.candidate.handshake.h2_window_update_increment = 15_663_105;
        evidence.candidate.handshake.h2_client_pings = 1;
        assert_eq!(admit(&evidence, &limits()), Err(Refusal::TlsH2Mismatch));
        let report = client_hello_report(
            &evidence.chrome_reference.observation.handshake,
            &evidence.candidate.handshake,
        );
        assert!(report["diff"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "h2_client_pings"));
    }

    #[test]
    fn web_response_compares_every_h2_field_with_chrome_fetch_post() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.backend_id = "web-response".into();
        // Chrome fetch POST uses wire weight 219, not navigation's 255.
        evidence
            .chrome_reference
            .observation
            .handshake
            .h2_headers_priority_exclusive = true;
        evidence.candidate.handshake = evidence.chrome_reference.observation.handshake.clone();
        assert!(admit(&evidence, &limits()).is_ok());
        let measured = evidence.candidate.handshake.clone();
        let marker = format!(
            "{:x}",
            Sha256::digest(b"aegis-outer-h2-not-decrypted-in-this-stand")
        );
        for field in [
            "h2_preface",
            "h2_settings",
            "h2_window_update",
            "headers_priority_weight",
            "h2_headers_priority_exclusive",
            "h2_headers_priority_dependency",
            "h2_client_pings",
        ] {
            evidence.candidate.handshake = measured.clone();
            let candidate = &mut evidence.candidate.handshake;
            match field {
                "h2_preface" => candidate.h2_preface_sha256 = marker.clone(),
                "h2_settings" => candidate.h2_settings_sha256 = marker.clone(),
                "h2_window_update" => candidate.h2_window_update_increment = 0,
                "headers_priority_weight" => candidate.headers_priority_weight = 255,
                "h2_headers_priority_exclusive" => candidate.h2_headers_priority_exclusive = false,
                "h2_headers_priority_dependency" => candidate.h2_headers_priority_dependency = 1,
                "h2_client_pings" => candidate.h2_client_pings = 1,
                _ => unreachable!(),
            }
            assert_eq!(
                admit(&evidence, &limits()),
                Err(Refusal::TlsH2Mismatch),
                "{field}"
            );
            let report = client_hello_report(
                &evidence.chrome_reference.observation.handshake,
                &evidence.candidate.handshake,
            );
            assert!(report["diff"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == field));
        }
    }

    #[test]
    fn post_handshake_fields_other_than_bursts_are_required() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.candidate.post_handshake.direction_prefix = 9;
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::PostHandshakeMismatch)
        );
    }

    #[test]
    fn repository_fixture_cannot_pass_for_live_chrome() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.chrome_reference.kind = ChromeReferenceKind::RepositoryFixture;
        evidence.chrome_reference.live_chrome_capture = false;
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::ChromeReferenceIsNotALiveCapture)
        );
    }

    #[test]
    fn predeclared_limits_are_not_relaxed_to_the_measured_error() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let evidence = evidence(Some(detector), trials, 2);
        let mut tight = limits();
        tight.max_empirical_fpr = 0.1;
        assert_eq!(
            admit(&evidence, &tight),
            Err(Refusal::DetectorOutsideDeclaredLimits)
        );
        let mut late = limits();
        late.declared_unix_ms = 300;
        assert_eq!(
            admit(&evidence, &late),
            Err(Refusal::LimitsDeclaredAfterEvaluation)
        );
    }

    #[test]
    fn live_reference_within_predeclared_limits_admits_without_population_claim() {
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut evidence = evidence(Some(detector), trials, 2);
        evidence.plugin_minimum_sum_error = Some(0.5);
        let receipt = admit(&evidence, &limits()).unwrap();
        assert!(receipt.admitted);
        assert!(receipt.full_chrome_parity);
        assert!(receipt.tls_h2_matches_reference);
        assert!(receipt.post_handshake_matches_reference);
        assert!(receipt.live_chrome_capture);
        assert_eq!(receipt.binary_sha256, hex(9));
        assert_eq!(receipt.profile_sha256, hex(8));
        assert_eq!(receipt.backend_id, "secure-h2");
        assert_eq!(receipt.chrome_reference_sha256, hex(7));
        assert_eq!(receipt.empirical_false_positive_rate, 0.25);
        assert_eq!(receipt.empirical_false_negative_rate, 0.25);
        assert_eq!(receipt.declared_max_empirical_fpr, 0.5);
        assert!(!receipt.plugin_error_is_detector_error);
        assert!(!receipt.thresholds_adjusted_to_result);
        assert!(!receipt.real_network_claim);
        for value in [
            receipt.population_false_positive_rate,
            receipt.population_false_negative_rate,
            receipt.population_total_variation,
            receipt.population_kl,
        ] {
            assert_eq!(value, "unknown");
        }
        evidence.plugin_minimum_sum_error = Some(0.0);
        assert_eq!(
            admit(&evidence, &limits()),
            Err(Refusal::PluginReferenceMismatch)
        );
        evidence.plugin_minimum_sum_error = None;
        evidence.asserts_population_guarantee = true;
        assert_eq!(admit(&evidence, &limits()), Err(Refusal::PopulationClaim));
    }

    #[test]
    fn checked_in_chrome_fixture_is_not_a_live_capture() {
        // Repository files only. This is not a namespace capture and not a
        // population measurement; the held-out trials below are the synthetic
        // detector fixture, not AEGIS or Chrome packets.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let profile = std::fs::read(root.join("aegis-chrome-profile/chrome-stable.toml")).unwrap();
        let preface =
            std::fs::read(root.join("aegis-chrome-profile/fixtures/h2-connection-preface.hex"))
                .unwrap();
        let profile_text = std::str::from_utf8(&profile).unwrap();
        let measured = profile_text
            .lines()
            .find_map(|line| line.strip_prefix("measured_chrome = \"")?.strip_suffix('"'))
            .unwrap();
        let major = profile_text
            .lines()
            .find_map(|line| line.strip_prefix("major = "))
            .unwrap();
        assert_eq!(measured.split('.').count(), 4);
        assert_eq!(measured.split('.').next(), Some(major));
        assert!(profile_text.contains("weight = 219"));
        assert!(profile_text.contains("connection_window_increment = 15663105"));
        let profile_sha = format!("{:x}", Sha256::digest(&profile));
        let preface_sha = format!("{:x}", Sha256::digest(&preface));
        assert_eq!(
            profile_sha,
            "65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9"
        );
        let altered_profile = profile_text.replacen("grease = true", "grease = false", 1);
        assert_ne!(altered_profile, profile_text);
        assert_ne!(
            format!("{:x}", Sha256::digest(altered_profile.as_bytes())),
            profile_sha
        );
        assert_eq!(
            preface_sha,
            "b2a79807ccc6099c6f1d592bc6462301f12ceeabe250610dc658a427bcbc1c40"
        );
        let preface_hex = std::str::from_utf8(&preface).unwrap().trim();
        let mut wire = Vec::with_capacity(preface_hex.len() / 2);
        for pair in preface_hex.as_bytes().chunks(2) {
            wire.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
        }
        assert_eq!(wire.len(), 70);
        let wire_sha = format!("{:x}", Sha256::digest(&wire));
        assert_eq!(
            wire_sha,
            "95ca0a15f686ce7684e44be733cd5808d4ee4a06357dc056e3eb94084364a5eb"
        );
        let (detector, trials) = crate::privacy_detector_eval::tests::matched_detector();
        let mut sample = evidence(Some(detector), trials, 2);
        sample.chrome_reference.kind = ChromeReferenceKind::RepositoryFixture;
        sample.chrome_reference.live_chrome_capture = false;
        sample.chrome_reference.capture_sha256 = profile_sha;
        sample
            .chrome_reference
            .observation
            .handshake
            .h2_preface_sha256 = wire_sha;
        sample.candidate.handshake = sample.chrome_reference.observation.handshake.clone();
        assert_eq!(
            admit(&sample, &limits()),
            Err(Refusal::ChromeReferenceIsNotALiveCapture)
        );
    }

    #[test]
    fn witness_and_camouflage_refusals_are_not_admission() {
        for reason in [
            "witness_score_is_not_a_held_out_detector",
            "transport_camouflage_is_not_a_held_out_detector",
        ] {
            let refusal = measurement_artifact_refusal(reason);
            assert_eq!(refusal["admitted"], false);
            assert_eq!(refusal["full_chrome_parity"], false);
            assert_eq!(refusal["population_kl"], "unknown");
            assert_eq!(refusal["real_network_claim"], false);
        }
    }
}
