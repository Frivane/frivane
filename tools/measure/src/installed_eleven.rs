//! Offline, fail-closed validator of retained installed observations. It never
//! launches a process, captures traffic, installs packages, or infers provenance
//! from a pathname. Independent observer trust is pinned outside the journal.
use serde::{Deserialize, Serialize};
mod acceptance;
mod bit_traps;
mod custody;
mod export_input;
#[cfg(test)]
mod gate_tests;
mod net_shaper;
mod network_calculus;
mod poisson_packet_channels;
mod preregistration;
mod raw_export;
#[cfg(test)]
#[path = "installed_eleven/raw_export_tests.rs"]
mod raw_export_tests;
mod shaping_lifecycle;
mod strict_json;
mod work_custody;
use serde_json::Value;
pub mod bandit_listener_custody;
mod catastrophic_cascade;
mod error_and_attack_tolerance;
mod non_stationary_bandits;
mod routing;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

mod minimum_entropy_coupling;
mod privacy_against_statistical_inference;
mod privacy_criterion;
#[cfg(all(test, unix))]
mod privacy_criterion_tests;
mod privacy_export;
#[cfg(all(test, unix))]
mod privacy_export_tests;
mod rate_distortion_for_encrypted_traffic;

const MAX_JSON: u64 = 16 * 1024 * 1024;
const MAX_BINARY: u64 = 512 * 1024 * 1024;
const MIN_SAMPLES: usize = 64;
const MAX_SAMPLES: usize = 65_536;
const INPUT_NAMES: [&str; 6] = [
    "client_binary",
    "relay_binary",
    "client_config",
    "relay_config",
    "capture",
    "inventory",
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    BitTraps,
    PrivacyAgainstStatisticalInference,
    NetShaper,
    RateDistortionForEncryptedTraffic,
    MinimumEntropyCoupling,
    NetworkCalculus,
    NonStationaryBandits,
    ErrorAndAttackTolerance,
    CatastrophicCascade,
    LowProbabilityDetectionOnAwgn,
    PoissonPacketChannels,
}
impl Work {
    const ALL: [Self; 11] = [
        Self::BitTraps,
        Self::PrivacyAgainstStatisticalInference,
        Self::NetShaper,
        Self::RateDistortionForEncryptedTraffic,
        Self::MinimumEntropyCoupling,
        Self::NetworkCalculus,
        Self::NonStationaryBandits,
        Self::ErrorAndAttackTolerance,
        Self::CatastrophicCascade,
        Self::LowProbabilityDetectionOnAwgn,
        Self::PoissonPacketChannels,
    ];
    fn consumer(self) -> &'static str {
        match self {
            Self::BitTraps => "relay_shaping/bittraps",
            Self::PrivacyAgainstStatisticalInference => "relay_shaping/adaptive_channel",
            Self::NetShaper => "relay_shaping/netshaper",
            Self::RateDistortionForEncryptedTraffic => "relay_shaping_liu/liu_channel",
            Self::MinimumEntropyCoupling => "relay_shaping/cover_stream",
            Self::NetworkCalculus => "carrier_runtime/arrival_envelope",
            Self::NonStationaryBandits => "relay/endpoint_bandit",
            Self::ErrorAndAttackTolerance => "endpoint_bandit/declared_connectivity",
            Self::CatastrophicCascade => "endpoint_bandit/dependency_cascade",
            Self::LowProbabilityDetectionOnAwgn => "none",
            Self::PoissonPacketChannels => "research_control/owned_poisson",
        }
    }
    fn adapter_gap(self) -> &'static str {
        match self {
            Self::BitTraps => {
                "conditional_history_and_local_lifecycle_exist_independent_population_and_joint_refusal_reference_missing"
            }
            Self::PrivacyAgainstStatisticalInference => "client_export_missing",
            Self::NetShaper => {
                "tail_and_reservation_session_retry_linkage_exist_independent_scope_population_and_joint_refusal_reference_missing"
            }
            Self::RateDistortionForEncryptedTraffic => "client_export_missing",
            Self::MinimumEntropyCoupling => "client_export_missing",
            Self::NetworkCalculus => {
                "local_fifo_replay_exists_frozen_workload_trial_join_and_failed_cap_custody_missing"
            }
            Self::NonStationaryBandits => {
                "local_dial_replay_exists_independent_listener_churn_trial_join_and_native_wire_gate_missing"
            }
            Self::ErrorAndAttackTolerance => {
                "routing_export_has_no_independent_attested_attack_reachability_metrics_adapter"
            }
            Self::CatastrophicCascade => {
                "routing_stage_export_has_no_independent_correlated_failure_recovery_adapter"
            }
            Self::LowProbabilityDetectionOnAwgn => "no_installed_awgn_consumer",
            Self::PoissonPacketChannels => {
                "finite_poisson_diagnostic_exists_complete_source_service_decode_and_capture_join_missing"
            }
        }
    }
    fn setting(self) -> &'static str {
        match self {
            Self::BitTraps => "bit_traps",
            Self::PrivacyAgainstStatisticalInference => "adaptive_channel",
            Self::NetShaper => "net_shaper",
            Self::RateDistortionForEncryptedTraffic => "liu_channel",
            Self::MinimumEntropyCoupling => "cover_stream",
            Self::NetworkCalculus => "arrival_envelope",
            _ => "",
        }
    }
    fn is_shaping(self) -> bool {
        !self.setting().is_empty()
    }
    fn slug(self) -> String {
        serde_json::to_value(self)
            .expect("unit enum serialization")
            .as_str()
            .unwrap()
            .into()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceScope {
    InstalledObservation,
    SourceOnly,
    ModelOnly,
    Refused,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    work: Work,
    run_id: String,
    inputs: BTreeMap<String, Artifact>,
    #[serde(default)]
    custody: Option<Artifact>,
    #[serde(default)]
    preregistration: Option<Artifact>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    #[serde(default)]
    process_export: Option<Artifact>,
    work: Work,
    law_work: Work,
    run_id: String,
    scope: EvidenceScope,
    domain: String,
    consumer: String,
    bindings: BTreeMap<String, String>,
    client_sent_bytes: u64,
    relay_received_bytes: u64,
    relay_sent_bytes: u64,
    client_received_bytes: u64,
    /// Explicit C->R then R->C. Never inferred from aggregate byte counts.
    directions: [Value; 2],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u8,
    observations: Vec<Observation>,
}

#[derive(Serialize)]
struct Receipt {
    version: u8,
    work: Work,
    run_id: String,
    scope: EvidenceScope,
    /// Full per-work acceptance, never just a bounded diagnostic.
    pass: bool,
    /// Diagnostics alone never meet the complete per-work acceptance contract.
    bounded_law_pass: bool,
    release_accepted: bool,
    reason: String,
    /// Capability gap, independent of an individual input's refusal reason.
    /// None of the current normalized diagnostics has an installed producer.
    adapter_status: &'static str,
    adapter_gap: &'static str,
    input_sha256: BTreeMap<String, String>,
    expected_input_sha256: BTreeMap<String, String>,
    manifest_sha256: Option<String>,
    journal_sha256: Option<String>,
    expected_journal_sha256: Option<String>,
    custody_sha256: Option<String>,
    preregistration_sha256: Option<String>,
    custody_valid: bool,
    observer_key_sha256: Option<String>,
    expected_commit: Option<String>,
    acceptance_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    coupling_entropy_report: Option<Value>,
    unverified_premises: Vec<&'static str>,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn hash_valid(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn run_id_valid(run: &str) -> bool {
    !run.is_empty()
        && run.len() <= 128
        && run
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("not_regular_file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err(invalid("empty_or_oversized_input"));
    }
    Ok(bytes)
}
fn hash_file(artifact: &Artifact) -> Result<String, &'static str> {
    if !hash_valid(&artifact.sha256) {
        return Err("invalid_expected_hash");
    }
    let mut file = File::open(&artifact.path).map_err(|_| "unreadable_input")?;
    let size = file.metadata().map_err(|_| "unreadable_input")?;
    if !size.is_file() || size.len() == 0 || size.len() > MAX_BINARY {
        return Err("input_size");
    }
    let mut hasher = Sha256::new();
    let mut buf = [0; 65536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|_| "unreadable_input")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_BINARY {
            return Err("input_size");
        }
        hasher.update(&buf[..n]);
    }
    let hash = format!("{hasher:x}", hasher = hasher.finalize());
    if hash != artifact.sha256 {
        return Err("input_hash_mismatch");
    }
    Ok(hash)
}
fn config(case: &Case, name: &str) -> Result<Value, &'static str> {
    let bytes = read_bounded(&case.inputs[name].path, MAX_JSON).map_err(|_| "config_unreadable")?;
    if digest(&bytes) != case.inputs[name].sha256 {
        return Err("input_hash_mismatch");
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "config_not_utf8")?;
    let value: toml::Value = toml::from_str(text).map_err(|_| "config_not_toml")?;
    serde_json::to_value(value).map_err(|_| "config_not_toml")
}

#[cfg(test)]
fn assess(case: &Case, observation: Option<&Observation>) -> Receipt {
    assess_with_trust(case, observation, None)
}

fn assess_with_trust(
    case: &Case,
    observation: Option<&Observation>,
    trust: Option<&custody::Trust>,
) -> Receipt {
    let mut receipt = Receipt {
        version: 1,
        work: case.work,
        run_id: case.run_id.clone(),
        scope: EvidenceScope::Refused,
        pass: false,
        bounded_law_pass: false,
        release_accepted: false,
        reason: "missing_observation".into(),
        adapter_status: "gap",
        adapter_gap: case.work.adapter_gap(),
        input_sha256: BTreeMap::new(),
        expected_input_sha256: case
            .inputs
            .iter()
            .map(|(name, a)| (name.clone(), a.sha256.clone()))
            .collect(),
        manifest_sha256: None,
        journal_sha256: None,
        expected_journal_sha256: None,
        custody_sha256: None,
        preregistration_sha256: None,
        custody_valid: false,
        observer_key_sha256: trust.map(|t| digest(&t.public_key)),
        expected_commit: trust.map(|t| t.commit.clone()),
        acceptance_reason: "bounded_law_not_verified".into(),
        coupling_entropy_report: None,
        unverified_premises: vec![
            "independent observer key, clock, complete inventory and OS observations must be trusted",
            "finite sample is not a population, secrecy, DP, regret or capacity theorem",
            "process symbols are not outer TLS/IP packets or Internet service guarantees",
        ],
    };
    let result = (|| -> Result<(), &'static str> {
        if case.inputs.len() != INPUT_NAMES.len()
            || INPUT_NAMES.iter().any(|n| !case.inputs.contains_key(*n))
        {
            return Err("input_roles");
        }
        // Verify every input before interpreting even source/model observations.
        for name in INPUT_NAMES {
            receipt
                .input_sha256
                .insert(name.into(), hash_file(&case.inputs[name])?);
        }
        let o = observation.ok_or("missing_observation")?;
        if o.work != case.work
            || o.law_work != case.work
            || o.run_id != case.run_id
            || !run_id_valid(&case.run_id)
        {
            return Err("foreign_work_or_run");
        }
        if o.bindings != receipt.input_sha256 {
            return Err("observation_binding_mismatch");
        }
        if o.scope != EvidenceScope::InstalledObservation {
            receipt.scope = o.scope;
            return Err("not_an_installed_observation");
        }
        if case.work == Work::LowProbabilityDetectionOnAwgn {
            return Err("no_installed_awgn_consumer");
        }
        if o.consumer != case.work.consumer() {
            return Err("missing_installed_consumer");
        }
        if o.domain != "process_export" {
            return Err("internal_symbols_are_not_external_packets");
        }
        if o.client_sent_bytes == 0
            || o.relay_sent_bytes == 0
            || o.client_sent_bytes != o.relay_received_bytes
            || o.relay_sent_bytes != o.client_received_bytes
        {
            return Err("no_bidirectional_exchange");
        }
        if case.work == Work::PoissonPacketChannels {
            if !o.directions.iter().all(export_input::has_raw) {
                return Err("installed_owned_poisson_export_lacks_source_departure_samples");
            }
            for direction in &o.directions {
                poisson_packet_channels::diagnose(direction)?;
            }
            for name in INPUT_NAMES {
                hash_file(&case.inputs[name])?;
            }
            return Ok(());
        }
        let client = config(case, "client_config")?;
        let relay = config(case, "relay_config")?;
        if let Some(export) = &o.process_export {
            let hash = hash_file(export)?;
            let bytes =
                read_bounded(&export.path, MAX_BINARY).map_err(|_| "routing_export_unreadable")?;
            if digest(&bytes) != hash {
                return Err("input_hash_mismatch");
            }
            routing::check(case.work, &client, export, &bytes)?;
            hash_file(export)?;
            for name in INPUT_NAMES {
                hash_file(&case.inputs[name])?;
            }
            return Ok(());
        }
        let settings = if case.work.is_shaping() {
            let c = client
                .pointer("/relay/authenticated_shaping")
                .ok_or("missing_client_profile")?;
            let r = relay
                .pointer("/transport/authenticated_shaping")
                .ok_or("missing_relay_profile")?;
            if c != r {
                return Err("profile_mismatch");
            }
            let profile: aegis_core::carrier_runtime::PrivacySettings = decode(c)?;
            profile.validate().map_err(|_| "invalid_runtime_profile")?;
            // No stream may stack incompatible owners.
            let owners = [
                "bit_traps",
                "net_shaper",
                "adaptive_channel",
                "liu_channel",
                "cover_stream",
                "poisson_pacing",
            ];
            let expected = usize::from(case.work != Work::NetworkCalculus);
            if owners.iter().filter(|name| c.get(**name).is_some()).count() != expected {
                return Err("incompatible_record_owners");
            }
            if (case.work == Work::NetworkCalculus
                && o.directions.iter().all(export_input::has_raw))
                || o.directions
                    .iter()
                    .all(|d| d.get("privacy_acceptance_file").is_some())
            {
                c
            } else {
                c.get(case.work.setting())
                    .ok_or("missing_installed_consumer")?
            }
        } else {
            client
                .pointer(if case.work == Work::NonStationaryBandits {
                    "/relay/endpoint_bandit/algorithm"
                } else {
                    "/relay/endpoint_bandit/dependency_policy"
                })
                .ok_or("missing_installed_consumer")?
        };
        for direction in &o.directions {
            check_law(case.work, settings, direction)?;
        }
        // Rehash after reads. This detects ordinary changes, not privileged ABA.
        for name in INPUT_NAMES {
            hash_file(&case.inputs[name])?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            receipt.scope = EvidenceScope::Refused;
            receipt.bounded_law_pass = true;
            receipt.reason = "full_law_and_installed_custody_adapter_missing".into();
            if let Some(o) = observation {
                let acceptance = (|| {
                    let verified = custody::verify(case, o, trust)?;
                    receipt.custody_sha256 = Some(verified.sha256.clone());
                    receipt.preregistration_sha256 = Some(verified.plan.sha256.clone());
                    receipt.custody_valid = true;
                    let evidence = acceptance::full_criterion(case, o, &verified)?;
                    if case.work == Work::MinimumEntropyCoupling {
                        receipt.coupling_entropy_report =
                            Some(privacy_criterion::entropy_report(o, &verified.plan)?);
                    }
                    authorize_pass(&mut receipt, &verified, evidence)
                })();
                match acceptance {
                    Ok(()) => {
                        receipt.acceptance_reason = "full_installed_criterion_verified".into()
                    }
                    Err(reason) => {
                        receipt.acceptance_reason = reason.into();
                        if case.custody.is_some() || case.preregistration.is_some() {
                            receipt.reason = reason.into();
                        }
                    }
                }
            }
        }
        Err(reason) => receipt.reason = reason.into(),
    }
    receipt
}

/// The only production assignment of pass=true. Adapters cannot bypass common
/// custody, preregistered precision or the observer's complete trial population.
fn authorize_pass(
    receipt: &mut Receipt,
    custody: &custody::VerifiedCustody,
    evidence: acceptance::FullCriterionEvidence,
) -> Result<(), &'static str> {
    let p = &evidence.population;
    let observed = &custody.population;
    if (p.started, p.completed, p.refused, p.unfinished)
        != (
            observed.started,
            observed.completed,
            observed.refused,
            observed.unfinished,
        )
        || p.trials != observed.trials
    {
        return Err("criterion_custody_population_mismatch");
    }
    acceptance::authorize(
        receipt.work,
        &receipt.run_id,
        receipt.custody_valid,
        receipt.bounded_law_pass,
        &custody.plan,
        evidence,
    )?;
    receipt.pass = true;
    receipt.release_accepted = true;
    receipt.scope = EvidenceScope::InstalledObservation;
    receipt.reason = "full_installed_criterion_verified".into();
    receipt.adapter_status = "ready";
    receipt.adapter_gap = "none";
    Ok(())
}

fn decode<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, &'static str> {
    serde_json::from_value(v.clone()).map_err(|_| "law_schema")
}
fn samples<T>(rows: &[T]) -> Result<(), &'static str> {
    if !(MIN_SAMPLES..=MAX_SAMPLES).contains(&rows.len()) {
        return Err("insufficient_or_excessive_sample");
    }
    Ok(())
}
fn number(v: &Value, name: &str) -> Result<u64, &'static str> {
    v.get(name)
        .and_then(Value::as_u64)
        .ok_or("missing_law_setting")
}
fn close(a: f64, b: f64) -> bool {
    a.is_finite() && b.is_finite() && (a - b).abs() <= 1e-9 * (1.0 + b.abs())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    arrival: u64,
    service: u64,
    real: u64,
    padding: u64,
    pending: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GaussianSlot {
    query: u64,
    noise: i64,
    release: u64,
    charged_n: u64,
    charged_d: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KernelDraws {
    reference: Vec<Vec<f64>>,
    draws: Vec<[usize; 2]>,
    client_kernel_sha256: String,
    relay_kernel_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Residence {
    accepted_ns: u64,
    admitted_ns: u64,
    flushed_ns: u64,
    bytes: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BanditRound {
    arm: usize,
    outbound: u64,
    inbound: u64,
    reward: u8,
    effective_trials: f64,
    mean: f64,
    bonus: f64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphObservation {
    eligible: Vec<usize>,
    observed_admitted: Vec<usize>,
}

fn check_law(work: Work, settings: &Value, data: &Value) -> Result<(), &'static str> {
    if data.get("privacy_acceptance_file").is_some() {
        return privacy_criterion::check_input(work, settings, data);
    }
    if export_input::has_raw(data) {
        return match work {
            Work::BitTraps => bit_traps::check(settings, data),
            Work::NetShaper => net_shaper::check(settings, data),
            Work::NetworkCalculus => network_calculus::check(settings, data),
            Work::PoissonPacketChannels => poisson_packet_channels::check(data),
            _ => Err("foreign_raw_export_work"),
        };
    }
    if export_input::has_privacy(data) {
        return match work {
            Work::PrivacyAgainstStatisticalInference => {
                privacy_against_statistical_inference::check(settings, data)
            }
            Work::RateDistortionForEncryptedTraffic => {
                rate_distortion_for_encrypted_traffic::check(settings, data)
            }
            Work::MinimumEntropyCoupling => minimum_entropy_coupling::check(settings, data),
            _ => Err("foreign_process_export"),
        };
    }
    match work {
        Work::BitTraps => {
            let rows: Vec<Slot> = decode(data)?;
            samples(&rows)?;
            if rows.len() as u64 != number(settings, "slots")? {
                return Err("public_slot_count");
            }
            let service: Vec<(u64, u64)> = decode(&settings["service"])?;
            if service.is_empty()
                || service.len() > 64
                || service.iter().any(|(_, w)| *w == 0)
                || service.windows(2).any(|w| w[0].0 >= w[1].0)
            {
                return Err("service_alphabet");
            }
            let mut queue = 0u64;
            let mut counts = vec![0u64; service.len()];
            for row in &rows {
                queue = queue.checked_add(row.arrival).ok_or("queue_overflow")?;
                let index = service
                    .iter()
                    .position(|v| v.0 == row.service)
                    .ok_or("service_support")?;
                counts[index] += 1;
                if queue > number(settings, "queue_cap")?
                    || row.real != queue.min(row.service)
                    || row.padding != row.service - row.real
                {
                    return Err("bittraps_queue_padding_law");
                }
                queue -= row.real;
                if row.pending != queue {
                    return Err("bittraps_fifo_recurrence");
                }
            }
            if queue != 0 {
                return Err("undrained_epoch");
            }
            frequencies(
                &counts,
                &service.iter().map(|v| v.1 as f64).collect::<Vec<_>>(),
            )
        }
        Work::NetShaper => {
            let rows: Vec<GaussianSlot> = decode(data)?;
            samples(&rows)?;
            if rows.len() as u64 != number(settings, "slots")? {
                return Err("public_slot_count");
            }
            let c = number(settings, "queue_cap")?;
            let sigma = number(settings, "sigma_bytes")?;
            if sigma == 0 || c > 1_048_576 {
                return Err("gaussian_parameters");
            }
            let mut sum = 0.0;
            let mut squares = 0.0;
            for row in &rows {
                let release = (i128::from(row.query) + i128::from(row.noise))
                    .clamp(0, i128::from(number(settings, "release_cap")?));
                if row.query > c || i128::from(row.release) != release || row.charged_d == 0 {
                    return Err("netshaper_clipped_query_law");
                }
                let required_n = u128::from(rows.len() as u64) * u128::from(c).pow(2);
                let required_d = 2 * u128::from(sigma).pow(2);
                if u128::from(row.charged_n)
                    .checked_mul(required_d)
                    .ok_or("accounting_overflow")?
                    != required_n * u128::from(row.charged_d)
                {
                    return Err("netshaper_reference_charge");
                }
                let noise = row.noise as f64 / sigma as f64;
                sum += noise;
                squares += noise * noise;
            }
            let n = rows.len() as f64;
            if !sum.is_finite()
                || !squares.is_finite()
                || (sum / n).abs() > 0.5
                || !(0.25..=2.0).contains(&(squares / n))
            {
                return Err("gaussian_empirical_moments");
            }
            Ok(())
        }
        Work::PrivacyAgainstStatisticalInference | Work::RateDistortionForEncryptedTraffic => {
            let law: KernelDraws = decode(data)?;
            samples(&law.draws)?;
            // A digest of the actual exported finite reference, not merely two
            // matching arbitrary labels. This is not an optimizer certificate.
            let hash = digest(&serde_json::to_vec(&law.reference).map_err(|_| "kernel_schema")?);
            if law.client_kernel_sha256 != hash || law.relay_kernel_sha256 != hash {
                return Err("kernel_binding");
            }
            if law.reference.is_empty() || law.reference.len() > 128 {
                return Err("kernel_dimensions");
            }
            let mut counts = Vec::new();
            for reference in &law.reference {
                if reference.is_empty()
                    || reference.len() > 32
                    || reference.iter().any(|p| !p.is_finite() || *p < 0.0)
                    || !close(reference.iter().sum(), 1.0)
                {
                    return Err("kernel_probabilities");
                }
                counts.push(vec![0u64; reference.len()]);
            }
            for [x, y] in law.draws {
                let count = counts
                    .get_mut(x)
                    .and_then(|r| r.get_mut(y))
                    .ok_or("kernel_draw_support")?;
                if law.reference[x][y] == 0.0 {
                    return Err("kernel_zero_support");
                }
                *count += 1;
            }
            for (count, reference) in counts.iter().zip(&law.reference) {
                frequencies(count, reference)?;
            }
            // Contexts and training are process-export premises; the two works
            // retain distinct work IDs/consumers and cannot exchange receipts.
            if settings.as_object().is_none_or(|o| o.is_empty()) {
                return Err("missing_law_setting");
            }
            Ok(())
        }
        Work::MinimumEntropyCoupling => {
            if settings.get("conditional_model").is_some() {
                return Err("conditional_cover_export_not_supported_v1");
            }
            let tokens: Vec<usize> = decode(data)?;
            samples(&tokens)?;
            let weights: Vec<u64> = decode(&settings["weights"])?;
            if weights.is_empty() || weights.len() > 256 || weights.contains(&0) {
                return Err("cover_weights");
            }
            let mut counts = vec![0u64; weights.len()];
            for token in tokens {
                *counts.get_mut(token).ok_or("cover_symbol_support")? += 1;
            }
            frequencies(
                &counts,
                &weights.iter().map(|w| *w as f64).collect::<Vec<_>>(),
            )
        }
        Work::NetworkCalculus => {
            let rows: Vec<Residence> = decode(data)?;
            samples(&rows)?;
            let settings: aegis_core::traffic_privacy::network_calculus_guard::Settings =
                decode(settings)?;
            let bounds = settings.theoretical_bounds().map_err(|_| "nc_settings")?;
            let mut guard =
                aegis_core::traffic_privacy::network_calculus_guard::ArrivalGuard::new(settings, 0)
                    .map_err(|_| "nc_settings")?;
            let mut last_accept = 0;
            let mut last_flush = 0;
            for row in rows {
                if row.accepted_ns < last_accept
                    || row.admitted_ns < row.accepted_ns
                    || row.flushed_ns < row.admitted_ns
                    || row.flushed_ns < last_flush
                {
                    return Err("nc_fifo_clock");
                }
                if row.flushed_ns - row.accepted_ns > bounds.fifo_delay_ns_ceiling {
                    return Err("nc_observed_residence_bound");
                }
                guard
                    .admit(row.admitted_ns, row.bytes)
                    .map_err(|_| "nc_arrival_envelope")?;
                last_accept = row.accepted_ns;
                last_flush = row.flushed_ns;
            }
            Ok(())
        }
        Work::NonStationaryBandits => {
            let rows: Vec<BanditRound> = decode(data)?;
            samples(&rows)?;
            if rows.len() > 4096 {
                return Err("bandit_replay_work_cap");
            }
            let algorithm = settings
                .get("algorithm")
                .and_then(Value::as_str)
                .ok_or("bandit_algorithm")?;
            let xi = settings
                .get("xi")
                .and_then(Value::as_f64)
                .ok_or("bandit_xi")?;
            if !xi.is_finite() || !(0.5..=16.0).contains(&xi) || xi == 0.5 {
                return Err("bandit_xi");
            }
            for (i, row) in rows.iter().enumerate() {
                if row.arm >= 16
                    || row.reward > 1
                    || row.reward == 1 && (row.outbound == 0 || row.inbound == 0)
                {
                    return Err("bandit_outcome");
                }
                let (mut n, mut sum, mut horizon) = (0.0, 0.0, 0.0);
                for (j, past) in rows[..=i].iter().enumerate() {
                    let weight = match algorithm {
                        "sliding_window" => {
                            let window = number(settings, "rounds")?;
                            if !(1..=4096).contains(&window) {
                                return Err("bandit_window");
                            }
                            if i - j < window as usize {
                                1.0
                            } else {
                                0.0
                            }
                        }
                        "discounted" => {
                            let gamma = settings
                                .get("gamma")
                                .and_then(Value::as_f64)
                                .ok_or("bandit_gamma")?;
                            if !(0.0..1.0).contains(&gamma) || gamma == 0.0 {
                                return Err("bandit_gamma");
                            }
                            gamma.powi((i - j) as i32)
                        }
                        _ => return Err("bandit_algorithm"),
                    };
                    horizon += weight;
                    if past.arm == row.arm {
                        n += weight;
                        sum += weight * f64::from(past.reward);
                    }
                }
                let scale = if algorithm == "discounted" { 2.0 } else { 1.0 };
                if !close(row.effective_trials, n)
                    || !close(row.mean, sum / n)
                    || !close(row.bonus, scale * (xi * horizon.max(1.0).ln() / n).sqrt())
                {
                    return Err("bandit_global_round_equation");
                }
            }
            Ok(())
        }
        Work::ErrorAndAttackTolerance | Work::CatastrophicCascade => {
            let rows: Vec<GraphObservation> = decode(data)?;
            samples(&rows)?;
            let policy: aegis_core::research_topology::LiveDependencyPolicy = decode(settings)?;
            let count = policy.endpoint_nodes.len();
            for row in rows {
                // Compare separately exported live decisions, never use the
                // recomputed model as the observation itself.
                let admitted = policy
                    .admit(count, &row.eligible)
                    .map_err(|_| "graph_policy")?;
                if admitted != row.observed_admitted {
                    return Err("live_graph_decision_mismatch");
                }
            }
            Ok(())
        }
        Work::LowProbabilityDetectionOnAwgn | Work::PoissonPacketChannels => {
            Err("no_installed_consumer")
        }
    }
}

fn frequencies(counts: &[u64], weights: &[f64]) -> Result<(), &'static str> {
    let n: u64 = counts.iter().sum();
    if n < MIN_SAMPLES as u64 || n > MAX_SAMPLES as u64 || counts.len() != weights.len() {
        return Err("insufficient_or_excessive_sample");
    }
    let total: f64 = weights.iter().sum();
    if !total.is_finite() || total <= 0.0 {
        return Err("reference_weights");
    }
    for (&count, &weight) in counts.iter().zip(weights) {
        if !weight.is_finite()
            || weight < 0.0
            || weight == 0.0 && count != 0
            || (count as f64 / n as f64 - weight / total).abs() > 0.10
        {
            return Err("empirical_frequency_law");
        }
    }
    Ok(())
}

fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

pub fn run(
    input_json: &Path,
    journal_file: &Path,
    journal_sha256: &str,
    output_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    run_with_trust(
        input_json,
        journal_file,
        journal_sha256,
        output_dir,
        None,
        None,
    )
}

pub fn run_with_trust(
    input_json: &Path,
    journal_file: &Path,
    journal_sha256: &str,
    output_dir: &Path,
    custody_public_key: Option<&str>,
    expected_commit: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let trust = match (custody_public_key, expected_commit) {
        (None, None) => None,
        (Some(key), Some(commit)) => Some(custody::Trust::parse(key, commit).map_err(invalid)?),
        _ => return Err(invalid("custody_key_and_commit_required_together").into()),
    };
    let manifest_bytes = read_bounded(input_json, MAX_JSON)?;
    let manifest: Manifest = strict_json::from_slice(&manifest_bytes)?;
    if manifest.version != 1 || manifest.cases.len() > 11 {
        return Err(invalid("manifest_version_or_size").into());
    }
    let mut seen = BTreeSet::new();
    if manifest.cases.iter().any(|c| !seen.insert(c.work)) {
        return Err(invalid("duplicate_work").into());
    }
    // A corrupt/empty journal is a refusal for EVERY work, still with receipts.
    let journal_bytes = read_bounded(journal_file, MAX_JSON).ok();
    let actual_journal_hash = journal_bytes.as_deref().map(digest);
    let journal: Option<Journal> = journal_bytes
        .as_deref()
        .filter(|b| hash_valid(journal_sha256) && digest(b) == journal_sha256)
        .and_then(|b| strict_json::from_slice(b).ok());
    let journal_valid = journal.as_ref().is_some_and(|j| {
        j.version == 1
            && j.observations.len() <= 11
            && j.observations
                .iter()
                .map(|o| o.work)
                .collect::<BTreeSet<_>>()
                .len()
                == j.observations.len()
    });
    // Refuse existing outputs, including directories from a partial previous run.
    fs::create_dir(output_dir)?;
    let mut receipt_hashes = BTreeMap::new();
    let mut receipts = Vec::new();
    for work in Work::ALL {
        let missing = Case {
            work,
            run_id: String::new(),
            inputs: BTreeMap::new(),
            custody: None,
            preregistration: None,
        };
        let case = manifest
            .cases
            .iter()
            .find(|c| c.work == work)
            .unwrap_or(&missing);
        let observation = journal
            .as_ref()
            .filter(|_| journal_valid)
            .and_then(|j| j.observations.iter().find(|o| o.work == work));
        let mut receipt = assess_with_trust(case, observation, trust.as_ref());
        receipt.manifest_sha256 = Some(digest(&manifest_bytes));
        receipt.journal_sha256 = actual_journal_hash.clone();
        receipt.expected_journal_sha256 = Some(journal_sha256.into());
        if !journal_valid {
            receipt.pass = false;
            receipt.release_accepted = false;
            receipt.scope = EvidenceScope::Refused;
            receipt.reason = "journal_missing_invalid_or_hash_mismatch".into();
        }
        let path = output_dir.join(format!("{}.json", work.slug()));
        write_json(&path, &receipt)?;
        receipt_hashes.insert(work.slug(), digest(&fs::read(path)?));
        receipts.push(receipt);
    }
    let all_pass = receipts.iter().all(|r| r.pass);
    write_json(
        &output_dir.join("summary.json"),
        &serde_json::json!({
            "version":1,"manifest_sha256":digest(&manifest_bytes),
            "journal_sha256":actual_journal_hash,"expected_journal_sha256":journal_sha256,
            "receipt_sha256":receipt_hashes,"bounded_law_diagnostic_pass_count":receipts.iter().filter(|r|r.bounded_law_pass).count(),
            "work_pass_count":receipts.iter().filter(|r|r.pass).count(),
            "all_eleven_observed":all_pass,"b07_release_accepted":all_pass,
            "observer_key_sha256":trust.as_ref().map(|t|digest(&t.public_key)),
            "expected_commit":trust.as_ref().map(|t|&t.commit),
            "hash_binding_is_not_a_digital_signature":true
        }),
    )?;
    if !all_pass {
        return Err(invalid("installed_eleven_refused_see_receipts").into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "installed_eleven_tests.rs"]
mod tests;
