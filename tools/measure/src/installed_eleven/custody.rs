//! Offline observer attestation. The public key and candidate commit must be
//! independently pinned at invocation, never taken from the supplied evidence.
use super::acceptance::TrialOutcome;
use super::*;
use ring::signature::{UnparsedPublicKey, ED25519};

pub(super) struct Trust {
    pub public_key: [u8; 32],
    pub commit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    version: u8,
    document: Artifact,
    signature_ed25519: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    version: u8,
    work: Work,
    run_id: String,
    commit: String,
    started_unix_ns: u64,
    ended_unix_ns: u64,
    registered_unix_ns: u64,
    preregistration_sha256: String,
    bindings: BTreeMap<String, String>,
    direction_sha256: [String; 2],
    process_export_sha256: Option<String>,
    application_bytes: [u64; 4],
    /// Observer explicitly attests setup, idle, failures and teardown, not just success.
    complete_interval: bool,
    population: Vec<Trial>,
    /// Optional work-specific inputs covered by this same independent signature.
    work_evidence: Option<super::work_custody::Inputs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    id: u64,
    outcome: TrialOutcome,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema: String,
    version: u8,
    work: Work,
    run_id: String,
    commit: String,
    peers: [Process; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Process {
    role: String,
    host_id_sha256: String,
    boot_id_sha256: String,
    pid: u32,
    process_start_ticks: u64,
    observed_from_unix_ns: u64,
    observed_until_unix_ns: u64,
    executable_sha256: String,
    config_sha256: String,
    /// Retained exact installed DEB, not a package name/version assertion.
    package: Artifact,
    installed_package_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    version: u8,
    work: Work,
    run_id: String,
    peers: [CapturePeer; 2],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapturePeer {
    role: String,
    host_id_sha256: String,
    boot_id_sha256: String,
    pid: u32,
    process_start_ticks: u64,
    started_unix_ns: u64,
    ended_unix_ns: u64,
    dropped_packets: u64,
    packets: u64,
    file: Artifact,
}

pub(super) struct VerifiedCustody {
    pub sha256: String,
    pub plan: preregistration::VerifiedPlan,
    pub population: acceptance::Population,
    pub work_evidence: Option<super::work_custody::Inputs>,
}

fn hex_bytes(text: &str, length: usize) -> Result<Vec<u8>, &'static str> {
    if text.len() != length * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("custody_hex_encoding");
    }
    (0..length)
        .map(|i| {
            u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| "custody_hex_encoding")
        })
        .collect()
}

impl Trust {
    pub fn parse(key: &str, commit: &str) -> Result<Self, &'static str> {
        if !(commit.len() == 40 || commit.len() == 64)
            || !commit
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("custody_expected_commit");
        }
        Ok(Self {
            public_key: hex_bytes(key, 32)?.try_into().map_err(|_| "custody_key")?,
            commit: commit.into(),
        })
    }
}

pub(super) fn verify_signature(
    key: &[u8; 32],
    bytes: &[u8],
    signature: &str,
) -> Result<(), &'static str> {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(bytes, &hex_bytes(signature, 64)?)
        .map_err(|_| "custody_signature_invalid")
}

fn load<T: serde::de::DeserializeOwned>(artifact: &Artifact) -> Result<(T, Vec<u8>), &'static str> {
    hash_file(artifact)?;
    let bytes = read_bounded(&artifact.path, MAX_JSON).map_err(|_| "custody_unreadable")?;
    if digest(&bytes) != artifact.sha256 {
        return Err("custody_hash_mismatch");
    }
    let value = strict_json::from_slice(&bytes).map_err(|_| "custody_schema")?;
    Ok((value, bytes))
}

pub(super) fn verify(
    case: &Case,
    o: &Observation,
    trust: Option<&Trust>,
) -> Result<VerifiedCustody, &'static str> {
    let trust = trust.ok_or("custody_independent_trust_anchor_missing")?;
    if case.inputs.len() != INPUT_NAMES.len()
        || INPUT_NAMES
            .iter()
            .any(|name| !case.inputs.contains_key(*name))
    {
        return Err("custody_input_roles");
    }
    let hashes: BTreeMap<_, _> = case
        .inputs
        .iter()
        .map(|(role, artifact)| hash_file(artifact).map(|hash| (role.clone(), hash)))
        .collect::<Result<_, _>>()?;
    if hashes != o.bindings
        || o.work != case.work
        || o.law_work != case.work
        || o.run_id != case.run_id
        || !run_id_valid(&case.run_id)
    {
        return Err("custody_observation_binding");
    }
    let artifact = case.custody.as_ref().ok_or("custody_missing")?;
    let (seal, _): (Seal, _) = load(artifact)?;
    if seal.version != 1 {
        return Err("custody_seal_version");
    }
    let (doc, bytes): (Document, _) = load(&seal.document)?;
    verify_signature(&trust.public_key, &bytes, &seal.signature_ed25519)?;
    if doc.schema != "aegis.installed-custody"
        || doc.version != 1
        || doc.work != case.work
        || doc.run_id != case.run_id
        || doc.commit != trust.commit
        || doc.bindings != o.bindings
        || doc.started_unix_ns == 0
        || doc.ended_unix_ns <= doc.started_unix_ns
        || !doc.complete_interval
        || doc.application_bytes
            != [
                o.client_sent_bytes,
                o.relay_received_bytes,
                o.relay_sent_bytes,
                o.client_received_bytes,
            ]
        || doc.process_export_sha256.as_ref() != o.process_export.as_ref().map(|a| &a.sha256)
    {
        return Err("custody_identity_interval_or_binding");
    }
    for (direction, hash) in o.directions.iter().zip(&doc.direction_sha256) {
        if digest(&serde_json::to_vec(direction).map_err(|_| "custody_direction_schema")?) != *hash
        {
            return Err("custody_direction_binding");
        }
        // Resolve file-backed inputs NOW as well as at diagnostic use. The signed
        // wrapper pins their hash; a replacement or truncated export must refuse.
        export_input::verify_references(direction)?;
    }
    let plan_artifact = case
        .preregistration
        .as_ref()
        .ok_or("preregistration_missing")?;
    if doc.preregistration_sha256 != plan_artifact.sha256 {
        return Err("custody_preregistration_binding");
    }
    let plan = preregistration::load(plan_artifact, case.work, &case.run_id, doc.started_unix_ns)?;
    if doc.registered_unix_ns != plan.document.frozen_unix_ns
        || doc.registered_unix_ns >= doc.started_unix_ns
    {
        return Err("custody_preregistration_chronology");
    }
    if doc.ended_unix_ns - doc.started_unix_ns < plan.document.public_horizon_ns {
        return Err("custody_preregistered_horizon_not_observed");
    }
    let (inventory, _): (Inventory, _) = load(&case.inputs["inventory"])?;
    let (capture, _): (Capture, _) = load(&case.inputs["capture"])?;
    if inventory.schema != "aegis.installed-inventory"
        || inventory.version != 1
        || inventory.work != case.work
        || inventory.run_id != case.run_id
        || inventory.commit != trust.commit
        || capture.schema != "aegis.installed-capture"
        || capture.version != 1
        || capture.work != case.work
        || capture.run_id != case.run_id
    {
        return Err("custody_inventory_or_capture_identity");
    }
    for (i, role) in ["client", "relay"].iter().enumerate() {
        let p = &inventory.peers[i];
        let c = &capture.peers[i];
        if p.role != *role
            || c.role != *role
            || p.pid == 0
            || p.process_start_ticks == 0
            || !hash_valid(&p.host_id_sha256)
            || !hash_valid(&p.boot_id_sha256)
            || p.host_id_sha256 != c.host_id_sha256
            || p.boot_id_sha256 != c.boot_id_sha256
            || p.pid != c.pid
            || p.process_start_ticks != c.process_start_ticks
            || p.observed_from_unix_ns > doc.started_unix_ns
            || p.observed_until_unix_ns < doc.ended_unix_ns
            || c.started_unix_ns > doc.started_unix_ns
            || c.ended_unix_ns < doc.ended_unix_ns
            || c.started_unix_ns <= doc.registered_unix_ns
            || c.dropped_packets != 0
            || c.packets == 0
            || p.executable_sha256 != case.inputs[&format!("{role}_binary")].sha256
            || p.config_sha256 != case.inputs[&format!("{role}_config")].sha256
            || p.installed_package_sha256 != hash_file(&p.package)?
        {
            return Err("custody_process_package_or_capture_mismatch");
        }
        validate_pcap(c)?;
    }
    if doc.population.is_empty() || doc.population.len() > MAX_SAMPLES {
        return Err("custody_population_missing_or_size");
    }
    let mut ids = BTreeSet::new();
    let mut population = acceptance::Population {
        trials: BTreeMap::new(),
        started: doc.population.len() as u64,
        completed: 0,
        refused: 0,
        unfinished: 0,
        evaluated: 0,
    };
    for trial in &doc.population {
        if !ids.insert(trial.id) {
            return Err("custody_duplicate_trial");
        }
        population.trials.insert(trial.id, trial.outcome);
        match trial.outcome {
            TrialOutcome::Complete => population.completed += 1,
            TrialOutcome::Refused => population.refused += 1,
            TrialOutcome::Unfinished => population.unfinished += 1,
        }
    }
    if let Some(inputs) = &doc.work_evidence {
        inputs.bind(
            case,
            o,
            &plan.sha256,
            &inventory.peers[0].executable_sha256,
            [doc.started_unix_ns, doc.ended_unix_ns],
            &population,
        )?;
    }
    Ok(VerifiedCustody {
        sha256: artifact.sha256.clone(),
        plan,
        population,
        work_evidence: doc.work_evidence,
    })
}

/// Validate classic PCAP structurally without retaining packet headers/payload.
/// Unsupported PCAPNG refuses; never reinterpret it as an empty good capture.
fn validate_pcap(c: &CapturePeer) -> Result<(), &'static str> {
    hash_file(&c.file)?;
    let mut f = File::open(&c.file.path).map_err(|_| "custody_pcap_unreadable")?;
    let mut header = [0u8; 24];
    f.read_exact(&mut header)
        .map_err(|_| "custody_pcap_header")?;
    let (little, nanos) = match header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err("custody_pcap_format_unsupported"),
    };
    let u32_at = |bytes: &[u8]| {
        let b: [u8; 4] = bytes.try_into().expect("fixed pcap field");
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let version = if little { [2, 0, 4, 0] } else { [0, 2, 0, 4] };
    if header[4..8] != version || u32_at(&header[16..20]) == 0 {
        return Err("custody_pcap_header");
    }
    let snaplen = u32_at(&header[16..20]);
    let mut count = 0u64;
    let mut total = 24u64;
    let mut previous = 0;
    loop {
        let mut record = [0u8; 16];
        let first = f.read(&mut record[..1]).map_err(|_| "custody_pcap_read")?;
        if first == 0 {
            break;
        }
        f.read_exact(&mut record[1..])
            .map_err(|_| "custody_pcap_truncated")?;
        let seconds = u32_at(&record[..4]);
        let fraction = u32_at(&record[4..8]);
        let caplen = u32_at(&record[8..12]);
        let original = u32_at(&record[12..]);
        let scale = if nanos { 1 } else { 1000 };
        let timestamp = u64::from(seconds) * 1_000_000_000 + u64::from(fraction) * scale;
        total = total
            .checked_add(16 + u64::from(caplen))
            .ok_or("custody_pcap_size")?;
        if fraction >= 1_000_000_000 / scale as u32
            || caplen == 0
            || caplen != original
            || caplen > snaplen
            || total > MAX_BINARY
            || timestamp < previous
            || timestamp < c.started_unix_ns
            || timestamp > c.ended_unix_ns
        {
            return Err("custody_pcap_loss_clock_or_size");
        }
        let copied = io::copy(&mut (&mut f).take(u64::from(caplen)), &mut io::sink())
            .map_err(|_| "custody_pcap_read")?;
        if copied != u64::from(caplen) {
            return Err("custody_pcap_truncated");
        }
        count += 1;
        previous = timestamp;
    }
    if count != c.packets {
        return Err("custody_pcap_count");
    }
    hash_file(&c.file)?;
    Ok(())
}
