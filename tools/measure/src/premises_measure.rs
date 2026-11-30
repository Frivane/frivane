//! Offline B-8 observations. Completeness is not verification of provenance or
//! a Poisson/Internet service guarantee. Never opens sockets or captures traffic.
use crate::privacy_study::packet_rows::{extract_with_gap, Flow, Selection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

const MAX_MANIFEST: u64 = 4 * 1024 * 1024;
const MAX_CAPTURE: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_CAPTURE: usize = 64 * 1024 * 1024;
const MAX_EVENTS: usize = 32_768;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Study {
    schema_version: u8,
    source_kind: SourceKind,
    carrier_sha256: String,
    /// Must come from the predeclared trial inventory, not successful receipts.
    /// This tool checks exact coverage, but cannot authenticate that declaration.
    planned_pairs: Vec<String>,
    count_window_ns: u64,
    service_rate_bytes_per_second: u64,
    service_latency_ns: u64,
    attempts: Vec<Attempt>,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum SourceKind {
    SyntheticFixture,
    DeclaredFieldSource,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Completed,
    Refused,
    TimedOut,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    pair_id: String,
    label: u8,
    carrier_sha256: String,
    outcome: Outcome,
    /// Includes handshake through final terminal/drain or refusal cleanup.
    started_unix_us: u64,
    terminal_drained_unix_us: u64,
    local_horizon_ns: u64,
    /// Local monotonic clock, relative to the start of the observed interval.
    source: Vec<Event>,
    admission: Vec<Event>,
    send_completion: Vec<Event>,
    /// Receiver-local clock only. Never subtracted from sender timestamps.
    receiver: Vec<Event>,
    capture: Capture,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    path: PathBuf,
    sha256: String,
    independent_observer_declared: bool,
    started_unix_us: u64,
    finished_exclusive_unix_us: u64,
    flow: Flow,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    id: u64,
    ns: u64,
    bytes: u64,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn read(path: &Path, max: u64) -> Result<Vec<u8>, &'static str> {
    if !path.is_absolute() || path.as_os_str().len() > 4096 {
        return Err("premises input requires bounded absolute private paths");
    }
    aegis_core::secret_file::read(path, max)
        .map(|bytes| bytes.to_vec())
        .map_err(|_| "premises private descriptor read refused")
}
pub fn run(input: &Path, output: &Path) -> Result<(), &'static str> {
    let report = analyze(&read(input, MAX_MANIFEST)?)?;
    if !output.is_absolute() || output.as_os_str().len() > 4096 {
        return Err("premises output path refused");
    }
    let bytes = serde_json::to_vec_pretty(&report).map_err(|_| "premises encoding refused")?;
    aegis_core::secret_file::write_private_new(output, &bytes)
        .map_err(|_| "premises new private output refused")
}

fn events(
    events: &[Event],
    horizon: u64,
    unique: bool,
) -> Result<BTreeMap<u64, Event>, &'static str> {
    let mut map = BTreeMap::new();
    let mut previous = 0;
    for e in events {
        if e.ns < previous || e.ns >= horizon || e.bytes == 0 || e.bytes > 1_048_576 {
            return Err("premises event clock or byte bounds refused");
        }
        previous = e.ns;
        if map.insert(e.id, *e).is_some() && unique {
            return Err("duplicate local record identity");
        }
    }
    Ok(map)
}

// Descriptive empirical moments only. Undefined moments remain null, never a
// passing distribution test. Zero-count windows are included in Fano diagnostics.
fn moments(values: &[f64]) -> Value {
    if values.is_empty() {
        return json!({"samples":0,"mean":null,"variance":null,"cv_squared":null,"lag1_correlation":null});
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let variance = values.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    let correlation = if values.len() < 3 {
        None
    } else {
        let left = &values[..values.len() - 1];
        let right = &values[1..];
        let l = left.iter().sum::<f64>() / left.len() as f64;
        let r = right.iter().sum::<f64>() / right.len() as f64;
        let numerator = left
            .iter()
            .zip(right)
            .map(|(x, y)| (x - l) * (y - r))
            .sum::<f64>();
        let denominator = (left.iter().map(|x| (x - l).powi(2)).sum::<f64>()
            * right.iter().map(|y| (y - r).powi(2)).sum::<f64>())
        .sqrt();
        (denominator > 0.0).then(|| numerator / denominator)
    };
    json!({"samples":values.len(),"mean":mean,"variance":variance,
        "cv_squared":(mean>0.0).then(||variance/(mean*mean)),"lag1_correlation":correlation})
}
fn law(events: &[Event], horizon: u64, window: u64) -> Value {
    let mut counts = vec![0.0; (horizon / window) as usize];
    for e in events {
        counts[(e.ns / window) as usize] += 1.0;
    }
    let intervals: Vec<_> = events
        .windows(2)
        .map(|w| (w[1].ns - w[0].ns) as f64)
        .collect();
    let count_moments = moments(&counts);
    let fano = count_moments["mean"]
        .as_f64()
        .filter(|m| *m > 0.0)
        .map(|mean| count_moments["variance"].as_f64().unwrap_or(0.0) / mean);
    json!({"count":events.len(),"rate_per_second":events.len() as f64*1e9/horizon as f64,
        "interval_ns":moments(&intervals),"window_count_moments":count_moments,"window_count_fano":fano})
}

fn local(a: &Attempt, study: &Study) -> Result<Value, &'static str> {
    let source = events(&a.source, a.local_horizon_ns, true)?;
    let admitted = events(&a.admission, a.local_horizon_ns, true)?;
    let sent = events(&a.send_completion, a.local_horizon_ns, true)?;
    events(&a.receiver, a.local_horizon_ns, false)?;
    for e in &a.admission {
        if !source
            .get(&e.id)
            .is_some_and(|s| s.ns <= e.ns && s.bytes == e.bytes)
        {
            return Err("admission lacks matching source evidence");
        }
    }
    let mut max_residence = 0;
    let mut residuals = Vec::new();
    let mut previous = 0;
    for e in &a.send_completion {
        let admission = admitted
            .get(&e.id)
            .ok_or("send lacks matching admission evidence")?;
        if admission.ns > e.ns || admission.bytes != e.bytes {
            return Err("send contradicts admission evidence");
        }
        max_residence = max_residence.max(e.ns - admission.ns);
        residuals.push((e.ns - admission.ns.max(previous)) as f64);
        previous = e.ns;
    }
    let mut received = BTreeSet::new();
    let mut duplicates = 0;
    let mut reordered = 0;
    let order: BTreeMap<_, _> = a
        .send_completion
        .iter()
        .enumerate()
        .map(|(i, e)| (e.id, i))
        .collect();
    let mut highest = None;
    for e in &a.receiver {
        if !sent.get(&e.id).is_some_and(|s| s.bytes == e.bytes) {
            return Err("receiver lacks matching sent record");
        }
        if !received.insert(e.id) {
            duplicates += 1;
            continue;
        }
        let ordinal = order[&e.id];
        if highest.is_some_and(|h| ordinal < h) {
            reordered += 1;
        }
        highest = Some(highest.map_or(ordinal, |h: usize| h.max(ordinal)));
    }
    // Merge on the SAME local clock. Equal-time admissions precede completions.
    // In-flight bytes stay pending until a full local completion is observed.
    let mut timeline: Vec<_> = a
        .admission
        .iter()
        .map(|e| (e.ns, false, e.bytes))
        .chain(a.send_completion.iter().map(|e| (e.ns, true, e.bytes)))
        .collect();
    timeline.sort_unstable_by_key(|(ns, done, _)| (*ns, *done));
    timeline.push((a.local_horizon_ns, true, 0));
    let (mut pending, mut peak, mut deficit) = (0u64, 0u64, 0u64);
    let (mut busy_start, mut busy_admitted, mut busy_written) = (0u64, 0u64, 0u64);
    for (ns, done, bytes) in timeline {
        if pending > 0 {
            let expected = ((u128::from(ns - busy_start)
                .saturating_sub(u128::from(study.service_latency_ns))
                * u128::from(study.service_rate_bytes_per_second))
                / 1_000_000_000)
                .min(u128::from(busy_admitted)) as u64;
            deficit = deficit.max(expected.saturating_sub(busy_written));
        }
        if done {
            pending = pending
                .checked_sub(bytes)
                .ok_or("completion exceeds pending bytes")?;
            busy_written += bytes;
        } else {
            if pending == 0 {
                busy_start = ns;
                busy_admitted = 0;
                busy_written = 0;
            }
            pending += bytes;
            busy_admitted += bytes;
            peak = peak.max(pending);
        }
    }
    // FIFO completion must be a prefix, not merely preserve relative order
    // after silently filtering out older records that remain pending.
    let fifo = a.send_completion.iter().map(|e| e.id).eq(a
        .admission
        .iter()
        .take(a.send_completion.len())
        .map(|e| e.id));
    Ok(
        json!({"source_law":law(&a.source,a.local_horizon_ns,study.count_window_ns),
        "admission_law":law(&a.admission,a.local_horizon_ns,study.count_window_ns),
        "send_completion_law":law(&a.send_completion,a.local_horizon_ns,study.count_window_ns),
        "receiver_law":law(&a.receiver,a.local_horizon_ns,study.count_window_ns),
        "local_service_residual_ns":moments(&residuals),
        "peak_pending_bytes":peak,"pending_bytes_at_end":pending,"max_local_residence_ns":max_residence,
        "max_pending_age_at_end_ns":a.admission.iter().filter(|e|!sent.contains_key(&e.id)).map(|e|a.local_horizon_ns-e.ns).max(),
        "max_observed_busy_period_service_deficit_bytes":deficit,"fifo_among_completed_records":fifo,
        "source_not_admitted_records":source.len()-admitted.len(),
        "receiver_missing_records":sent.len()-received.len(),"receiver_duplicate_records":duplicates,"receiver_reordered_records":reordered}),
    )
}

fn analyze(bytes: &[u8]) -> Result<Value, &'static str> {
    if bytes.len() > MAX_MANIFEST as usize {
        return Err("premises manifest budget exceeded");
    }
    let study: Study =
        serde_json::from_slice(bytes).map_err(|_| "invalid or incomplete premises receipt")?;
    if study.schema_version != 1
        || !hash(&study.carrier_sha256)
        || study.planned_pairs.is_empty()
        || study.planned_pairs.len() > 128
        || study.attempts.len() != study.planned_pairs.len() * 2
        || study.count_window_ns == 0
        || study.service_rate_bytes_per_second == 0
        || study.service_rate_bytes_per_second > 1_000_000_000_000
        || study.service_latency_ns > 3_600_000_000_000
    {
        return Err("premises study bounds refused");
    }
    let plan: BTreeSet<_> = study.planned_pairs.iter().collect();
    if plan.len() != study.planned_pairs.len() || plan.iter().any(|id| !identifier(id)) {
        return Err("invalid predeclared pair inventory");
    }
    let mut seen = BTreeSet::new();
    let mut captures = BTreeSet::new();
    let mut horizons = BTreeMap::new();
    let mut total_events = 0usize;
    for a in &study.attempts {
        if !plan.contains(&a.pair_id)
            || a.label > 1
            || !seen.insert((&a.pair_id, a.label))
            || a.carrier_sha256 != study.carrier_sha256
        {
            return Err("missing duplicate unplanned or different-carrier H0/H1 attempt");
        }
        if a.local_horizon_ns == 0
            || a.local_horizon_ns > 3_600_000_000_000
            || a.local_horizon_ns % study.count_window_ns != 0
            || a.local_horizon_ns / study.count_window_ns > 4096
        {
            return Err("invalid fixed observation/count windows");
        }
        if horizons
            .insert(&a.pair_id, a.local_horizon_ns)
            .is_some_and(|old| old != a.local_horizon_ns)
        {
            return Err("unequal paired exposure horizons");
        }
        total_events = total_events
            .checked_add(
                a.source.len() + a.admission.len() + a.send_completion.len() + a.receiver.len(),
            )
            .ok_or("event budget exceeded")?;
        if total_events > MAX_EVENTS {
            return Err("combined event budget exceeded");
        }
        let c = &a.capture;
        if !hash(&c.sha256)
            || !captures.insert(&c.sha256)
            || !c.independent_observer_declared
            || c.started_unix_us > a.started_unix_us
            || a.started_unix_us > a.terminal_drained_unix_us
            || a.terminal_drained_unix_us >= c.finished_exclusive_unix_us
        {
            return Err("external capture missing copied or cropped before terminal/drain");
        }
    }
    let mut reports = Vec::new();
    let mut total_capture = 0usize;
    let mut remaining_rows = 262_144usize;
    for a in &study.attempts {
        let mut report = local(a, &study)?;
        let c = &a.capture;
        let data = read(&c.path, MAX_CAPTURE)?;
        total_capture = total_capture
            .checked_add(data.len())
            .ok_or("capture budget exceeded")?;
        if total_capture > MAX_TOTAL_CAPTURE || digest(&data) != c.sha256 {
            return Err("capture bytes budget or hash mismatch");
        }
        let (tsv, _) = crate::privacy_pcap::inspect(&data)?;
        // Whole declared capture, not a DATA-only selector. All directions,
        // handshake, retransmissions and terminal packets are retained.
        let (stats, _) = extract_with_gap(
            &tsv,
            &[Selection {
                flow: c.flow,
                started_us: c.started_unix_us,
                finished_us: c.finished_exclusive_unix_us,
            }],
            c.started_unix_us,
            c.finished_exclusive_unix_us,
            &mut remaining_rows,
            1000,
        )?;
        report["whole_wire"] =
            serde_json::to_value(stats[0]).map_err(|_| "wire encoding refused")?;
        report["capture_sha256"] = json!(c.sha256);
        report["pair_id"] = json!(a.pair_id);
        report["label"] = json!(a.label);
        report["outcome"] = json!(a.outcome);
        reports.push(report);
    }
    let refused = study
        .attempts
        .iter()
        .filter(|a| !matches!(a.outcome, Outcome::Completed))
        .count();
    Ok(
        json!({"schema_version":1,"input_sha256":digest(bytes),"carrier_sha256":study.carrier_sha256,
        "source_kind":study.source_kind,"complete_declared_inventory":true,
        "scope":"offline finite observations; admission -> local completion, not peer delivery; receiver clock independent; busy-period deficit at observed boundaries only",
        "provenance_and_inventory_independently_verified":false,"operational_claim_verified":false,
        "poisson_law_verified":false,"internet_service_curve_verified":false,
        "count_window_ns":study.count_window_ns,"service_rate_bytes_per_second":study.service_rate_bytes_per_second,
        "service_latency_ns":study.service_latency_ns,"attempt_count":reports.len(),
        "refusal_rate":refused as f64/reports.len() as f64,"attempts":reports}),
    )
}
#[cfg(test)]
mod tests;
