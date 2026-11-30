//! Frozen finite CDF/packet-feature checks, never a proof of an ideal M/M/1.
//! Caller must authenticate preregistration and independent raw capture custody.
use aegis_core::research_export::{Event, ExportRow, Outcome, PoissonPhase, ResearchWork};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

type Streams = BTreeMap<u64, Vec<ExportRow>>;

/// Address/payload-free finite diagnostic for the common gate to retain. None
/// of these fields attests an installed process or authenticates a capture.
#[derive(Debug, Serialize)]
pub(crate) struct Diagnostic {
    pub source: ExponentialDiagnostic,
    pub service: ExponentialDiagnostic,
    pub h0_trials: u64,
    pub h1_trials: u64,
    pub feature_tv: f64,
    pub feature_tv_upper: f64,
    pub feature_tv_precision: f64,
    pub service_scope: &'static str,
    pub packet_scope: &'static str,
    /// Bind the separate observer bytes, not a normalized/selected sample.
    /// These digests are integration handles, NOT authenticated custody flags.
    pub independent_service_sha256: String,
    pub retained_capture_sha256: Vec<String>,
}
#[derive(Debug, Serialize)]
pub(crate) struct ExponentialDiagnostic {
    pub samples: usize,
    pub reference_rate_pps: f64,
    pub estimated_rate_pps: f64,
    pub cdf_distance: f64,
    pub cdf_upper: f64,
    pub cdf_precision: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Experiment {
    pub peer_export_jsonl: String,
    /// Verbatim independent FIFO observer file, not process TimingService.
    pub independent_service_jsonl: String,
    pub plan: Plan,
    pub population: Vec<Trial>,
    pub captures: Vec<Capture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub version: u8,
    pub native_variant: NativeVariant,
    /// Fixed before observation. Never stop at whichever N looks sufficient.
    pub h0_trials: usize,
    pub h1_trials: usize,
    pub originals_per_h1_trial: usize,
    pub control_bytes_per_h1_trial: u64,
    pub native_profile_sha256: String,
    /// Legitimate arrivals, NOT the rate of exponential RNG proposals.
    pub source_rate_pps: f64,
    /// Independently observed FIFO busy-service rate, NOT native-write duration
    /// or configured capacity. IID/exogeneity remain experimental premises.
    pub service_rate_pps: f64,
    pub service_boundary: String,
    pub service_clock_resolution_ns: u64,
    pub alpha: f64,
    pub cdf_precision: f64,
    pub max_cdf_distance: f64,
    pub tv_precision: f64,
    pub max_feature_tv: f64,
    pub max_lateness_ns: u64,
    pub capture_duration_ns: u64,
    /// Public same-carrier descriptor identity, not an address or peer secret.
    pub carrier_sha256: String,
    /// Frozen total-physical-packet-count feature, with an explicit tail bin.
    pub packet_count_edges: Vec<u64>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Hypothesis {
    H0,
    H1,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum NativeVariant {
    Timing,
    Insertion,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Trial {
    pub id: u64,
    pub hypothesis: Hypothesis,
    pub outcome: Outcome,
    /// H0 is an independently captured legitimate baseline, without this owner.
    /// H1 names exactly one source, collector and application-delivery stream.
    pub source_stream: Option<u64>,
    pub collector_stream: Option<u64>,
    pub delivery_stream: Option<u64>,
    pub sender_control_stream: Option<u64>,
    pub receiver_control_stream: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Capture {
    pub trial_id: u64,
    pub carrier_sha256: String,
    pub retained_capture_sha256: String,
    pub pcap_hex: String,
    pub origin_unix_ns: u64,
    pub start_ns: u64,
    pub end_ns: u64,
    pub dropped_packets: u64,
    /// Independent outer observations, never inferred from the process export.
    /// Includes setup, idle, failure/terminal and teardown packets.
    pub packets: Vec<Packet>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Packet {
    pub at_ns: u64,
    pub bytes: u32,
}

fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}
fn probability(value: f64) -> bool {
    value.is_finite() && value > 0.0 && value < 1.0
}

impl Plan {
    fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1
            || self.h0_trials == 0
            || self.h1_trials == 0
            || self.originals_per_h1_trial < 2
            || self.control_bytes_per_h1_trial == 0
            || !hash(&self.native_profile_sha256)
            || self.h0_trials > super::super::MAX_SAMPLES / 2
            || self.h1_trials > super::super::MAX_SAMPLES / 2
            || self.originals_per_h1_trial > super::super::MAX_SAMPLES
            || !self.source_rate_pps.is_finite()
            || self.source_rate_pps <= 0.0
            || !self.service_rate_pps.is_finite()
            || self.service_rate_pps <= self.source_rate_pps
            || self.service_boundary != "independent_fifo_enqueue_start_complete"
            || self.service_clock_resolution_ns > self.max_lateness_ns
            || !probability(self.alpha)
            || self.alpha > 0.1
            || !probability(self.cdf_precision)
            || !probability(self.max_cdf_distance)
            || self.cdf_precision >= self.max_cdf_distance
            || !probability(self.tv_precision)
            || !probability(self.max_feature_tv)
            || self.tv_precision >= self.max_feature_tv
            || self.capture_duration_ns == 0
            || !hash(&self.carrier_sha256)
            || self.packet_count_edges.is_empty()
            || self.packet_count_edges.len() > 31
            || self.packet_count_edges.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("poisson_invalid_law_precision_plan");
        }
        Ok(())
    }
}

/// DKW simultaneous CDF band against a declared exponential reference. The
/// alpha/3 allocation leaves one part for each law and one for packet features.
/// IID/representative units remain an explicit experimental premise.
fn exponential(
    samples: &mut [u64],
    rate: f64,
    plan: &Plan,
) -> Result<ExponentialDiagnostic, &'static str> {
    if samples.is_empty() {
        return Err("poisson_empty_source_or_service_population");
    }
    let radius = ((6.0 / plan.alpha).ln() / (2.0 * samples.len() as f64)).sqrt();
    if radius > plan.cdf_precision {
        return Err("poisson_preregistered_cdf_precision_not_reached");
    }
    samples.sort_unstable();
    let n = samples.len() as f64;
    let mut distance = 0.0f64;
    for (i, &ns) in samples.iter().enumerate() {
        let reference = -(-rate * ns as f64 / 1e9).exp_m1();
        distance = distance
            .max((i as f64 / n - reference).abs())
            .max(((i + 1) as f64 / n - reference).abs());
    }
    if distance + radius > plan.max_cdf_distance {
        return Err("poisson_observed_source_or_service_law_outside_plan");
    }
    let total: u128 = samples.iter().map(|&ns| u128::from(ns)).sum();
    if total == 0 {
        return Err("poisson_zero_source_or_service_duration");
    }
    Ok(ExponentialDiagnostic {
        samples: samples.len(),
        reference_rate_pps: rate,
        estimated_rate_pps: n * 1e9 / total as f64,
        cdf_distance: distance,
        cdf_upper: distance + radius,
        cdf_precision: radius,
    })
}

pub(super) fn terminal(rows: &[ExportRow], outcome: Outcome) -> Result<(), &'static str> {
    match rows.last().map(|r| &r.event) {
        Some(Event::End {
            outcome: actual,
            pending,
            ..
        }) if (outcome != Outcome::Complete || *actual == Outcome::Complete)
            && (*actual != Outcome::Complete || *pending == 0) =>
        {
            Ok(())
        }
        Some(Event::Aborted) if outcome != Outcome::Complete => Ok(()),
        _ => Err("poisson_missing_or_inconsistent_terminal_population"),
    }
}

#[derive(Default)]
pub(super) struct Samples {
    pub(super) intervals: Vec<u64>,
    services: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndependentService {
    trial_id: u64,
    index: u64,
    bytes: u64,
    arrival_ns: u64,
    started_ns: u64,
    completed_ns: u64,
}

fn independent_services(raw: &str) -> Result<BTreeMap<u64, Vec<IndependentService>>, &'static str> {
    if raw.is_empty() || raw.len() > 16 * 1024 * 1024 || !raw.ends_with('\n') {
        return Err("poisson_independent_service_jsonl_required");
    }
    let mut trials: BTreeMap<u64, Vec<IndependentService>> = BTreeMap::new();
    for (index, line) in raw.lines().enumerate() {
        if index >= super::super::MAX_SAMPLES {
            return Err("poisson_independent_service_population_cap");
        }
        let row: IndependentService =
            serde_json::from_str(line).map_err(|_| "poisson_invalid_independent_service_row")?;
        trials.entry(row.trial_id).or_default().push(row);
    }
    Ok(trials)
}

/// Reconstruct busy service, excluding waiting/idle time. A native write,
/// exponential proposal or configured capacity is not an observation here.
/// This checks FCFS/work-conservation to the registered observation resolution;
/// common custody must establish the separate observer and record identity.
fn service_series(
    rows: &[IndependentService],
    source: &[ExportRow],
    plan: &Plan,
    samples: &mut Samples,
) -> Result<(), &'static str> {
    let originals: Vec<_> = source
        .iter()
        .filter_map(|r| match r.event {
            Event::TimingSource { bytes, .. } => Some(bytes),
            Event::Poisson {
                phase: PoissonPhase::SourceArrival,
                bytes,
                ..
            } => Some(bytes),
            _ => None,
        })
        .collect();
    if rows.len() != originals.len() {
        return Err("poisson_independent_service_incomplete_population");
    }
    let mut previous_completion = 0;
    let mut previous_arrival = 0;
    for (index, row) in rows.iter().enumerate() {
        let available = row.arrival_ns.max(previous_completion);
        if row.index != index as u64
            || originals[index] != row.bytes
            || row.bytes == 0
            || row.arrival_ns < previous_arrival
            || row.started_ns < available
            || row.started_ns - available > plan.service_clock_resolution_ns
            || row.completed_ns <= row.started_ns
        {
            return Err("poisson_independent_service_fifo_clock_or_work_conservation");
        }
        samples.services.push(row.completed_ns - row.started_ns);
        previous_completion = row.completed_ns;
        previous_arrival = row.arrival_ns;
    }
    Ok(())
}

fn series(
    source: &[ExportRow],
    collector: &[ExportRow],
    delivery: &[ExportRow],
    collector_id: u64,
    trial: &Trial,
    plan: &Plan,
    samples: &mut Samples,
) -> Result<(), &'static str> {
    terminal(source, trial.outcome)?;
    terminal(collector, trial.outcome)?;
    terminal(delivery, trial.outcome)?;
    if !matches!(
        collector.first().map(|r| &r.event),
        Some(Event::TimingCollectorStarted)
    ) || !matches!(delivery.first().map(|r| &r.event), Some(Event::PoissonLink { collector_stream }) if *collector_stream == collector_id)
    {
        return Err("poisson_collector_delivery_link_mismatch");
    }
    let mut arrivals = Vec::new();
    let mut departures = Vec::new();
    for row in source {
        match row.event {
            Event::TimingSource {
                index,
                bytes,
                arrival_ns,
            } => {
                if index != arrivals.len() as u64
                    || bytes == 0
                    || arrivals.last().is_some_and(|&(at, _)| at >= arrival_ns)
                {
                    return Err("poisson_source_sequence_or_clock");
                }
                if let Some(&(previous, _)) = arrivals.last() {
                    samples.intervals.push(arrival_ns - previous);
                }
                arrivals.push((arrival_ns, bytes));
            }
            Event::TimingService {
                index,
                bytes,
                arrival_ns,
                nominal_ns,
                admitted_ns,
                started_ns,
                completed_ns,
                lateness_ns,
                ..
            } => {
                if index != departures.len() as u64
                    || arrivals.get(index as usize) != Some(&(arrival_ns, bytes))
                    || arrival_ns > admitted_ns
                    || admitted_ns > started_ns
                    || started_ns > completed_ns
                    || nominal_ns > started_ns
                    || completed_ns.saturating_sub(nominal_ns) != lateness_ns
                    || lateness_ns > plan.max_lateness_ns
                    || departures
                        .last()
                        .is_some_and(|&(_, previous)| previous > started_ns)
                {
                    return Err("poisson_service_fifo_clock_or_lateness");
                }
                departures.push((bytes, completed_ns));
            }
            Event::End { .. } | Event::Aborted => {}
            _ => return Err("poisson_source_service_boundary_missing_or_substituted"),
        }
    }
    let mut received = Vec::new();
    for row in collector {
        match row.event {
            Event::TimingReceived {
                index,
                bytes,
                arrival_ns,
            } => {
                if index != received.len() as u64
                    || bytes == 0
                    || received.last().is_some_and(|&(at, _)| at > arrival_ns)
                {
                    return Err("poisson_receiver_sequence_or_clock");
                }
                received.push((arrival_ns, bytes));
            }
            Event::TimingCollectorStarted if row.sequence == 0 => {}
            Event::TimingCollectorReadFailed { .. } if trial.outcome != Outcome::Complete => {}
            Event::End { .. } | Event::Aborted => {}
            _ => return Err("poisson_foreign_collector_event"),
        }
    }
    let mut delivered = 0;
    for row in delivery {
        match row.event {
            Event::PoissonLink { collector_stream }
                if row.sequence == 0 && collector_stream == collector_id => {}
            Event::Poisson {
                phase: PoissonPhase::Delivered,
                index,
                bytes,
                records,
                ..
            } => {
                if index != delivered as u64
                    || records != index + 1
                    || received.get(delivered).map(|&(_, n)| n) != Some(bytes)
                {
                    return Err("poisson_application_delivery_sequence");
                }
                delivered += 1;
            }
            Event::End { .. } | Event::Aborted => {}
            _ => return Err("poisson_foreign_delivery_event"),
        }
    }
    if trial.outcome == Outcome::Complete
        && (arrivals.len() != plan.originals_per_h1_trial
            || arrivals.len() != departures.len()
            || departures.len() != received.len()
            || received.len() != delivered
            || departures
                .iter()
                .zip(&received)
                .any(|(&(a, _), &(_, b))| a != b))
    {
        return Err("poisson_incomplete_original_fifo_population");
    }
    Ok(())
}

fn native_control(
    rows: &[ExportRow],
    sender: bool,
    owner: Option<u64>,
    trial: &Trial,
    plan: &Plan,
) -> Result<(), &'static str> {
    terminal(rows, trial.outcome)?;
    if !matches!(rows.first().map(|r| &r.event), Some(Event::PoissonNativeStarted {sender: role}) if *role == sender)
    {
        return Err("poisson_native_control_role_missing");
    }
    let mut linked = false;
    let mut profile = false;
    let mut phases = Vec::new();
    for row in &rows[1..] {
        match row.event {
            Event::PoissonProfile { descriptor_sha256 } if !profile && !linked => {
                let actual: String = descriptor_sha256
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                if actual != plan.native_profile_sha256 {
                    return Err("poisson_native_peer_profile_mismatch");
                }
                profile = true;
            }
            Event::PoissonOwnerLink { owner_stream }
                if profile && !linked && phases.is_empty() && Some(owner_stream) == owner =>
            {
                linked = true
            }
            Event::Poisson {
                phase,
                index,
                bytes,
                records,
                lateness_ns,
            } if linked => {
                if index != 0
                    || bytes != plan.control_bytes_per_h1_trial
                    || records != plan.originals_per_h1_trial as u64
                    || lateness_ns != 0
                {
                    return Err("poisson_native_control_decode_ack_count_or_length");
                }
                phases.push(phase);
            }
            Event::End { .. } | Event::Aborted => {}
            _ => return Err("poisson_native_control_link_or_foreign_event"),
        }
    }
    let expected = if sender {
        vec![PoissonPhase::DecodeAck]
    } else {
        vec![PoissonPhase::ControlDecoded, PoissonPhase::DecodeAck]
    };
    if (trial.outcome == Outcome::Complete && (!profile || !linked || phases != expected))
        || !expected.starts_with(&phases)
    {
        return Err("poisson_native_control_decode_ack_population");
    }
    Ok(())
}

pub(super) fn check(local: &Streams, experiment: &Experiment) -> Result<Diagnostic, &'static str> {
    let plan = &experiment.plan;
    plan.validate()?;
    if experiment.population.is_empty()
        || experiment.population.len() > super::super::MAX_SAMPLES
        || experiment.population.len() != plan.h0_trials + plan.h1_trials
        || experiment.captures.len() != experiment.population.len()
    {
        return Err("poisson_incomplete_trial_or_capture_population");
    }
    let peer = super::super::raw_export::streams(
        &json!({"export_jsonl": experiment.peer_export_jsonl}),
        ResearchWork::PoissonPacketChannels,
    )?;
    let mut ids = BTreeSet::new();
    let mut sources = BTreeSet::new();
    let mut receivers = BTreeSet::new();
    let mut captures = BTreeSet::new();
    let mut samples = Samples::default();
    let independent = independent_services(&experiment.independent_service_jsonl)?;
    let mut service_trials = BTreeSet::new();
    // Include the terminal outcome in the frozen packet-count feature: failure
    // observability must not be discarded by conditioning on successful H1.
    let bins = (plan.packet_count_edges.len() + 1) * 3;
    let mut counts = [vec![0u64; bins], vec![0u64; bins]];
    let mut total_packets = 0usize;
    let mut censored = false;
    let mut trials_per_arm = [0usize; 2];
    let capture_by_id: BTreeMap<_, _> = experiment
        .captures
        .iter()
        .map(|c| (c.trial_id, c))
        .collect();
    if capture_by_id.len() != experiment.captures.len() {
        return Err("poisson_duplicate_capture_trial");
    }
    for trial in &experiment.population {
        if !ids.insert(trial.id) {
            return Err("poisson_duplicate_trial");
        }
        match (
            trial.hypothesis,
            trial.source_stream,
            trial.collector_stream,
            trial.delivery_stream,
        ) {
            (Hypothesis::H1, Some(source), Some(collector), Some(delivery))
                if plan.native_variant == NativeVariant::Timing =>
            {
                if collector == delivery
                    || !sources.insert(source)
                    || !receivers.insert(collector)
                    || !receivers.insert(delivery)
                {
                    return Err("poisson_duplicate_or_reused_stream");
                }
                series(
                    local.get(&source).ok_or("poisson_missing_source_stream")?,
                    peer.get(&collector)
                        .ok_or("poisson_missing_collector_stream")?,
                    peer.get(&delivery)
                        .ok_or("poisson_missing_delivery_stream")?,
                    collector,
                    trial,
                    plan,
                    &mut samples,
                )?;
                let sender_control = trial
                    .sender_control_stream
                    .ok_or("poisson_native_sender_control_missing")?;
                let receiver_control = trial
                    .receiver_control_stream
                    .ok_or("poisson_native_receiver_control_missing")?;
                if !sources.insert(sender_control) || !receivers.insert(receiver_control) {
                    return Err("poisson_duplicate_or_reused_stream");
                }
                native_control(
                    local
                        .get(&sender_control)
                        .ok_or("poisson_missing_native_control_stream")?,
                    true,
                    Some(source),
                    trial,
                    plan,
                )?;
                native_control(
                    peer.get(&receiver_control)
                        .ok_or("poisson_missing_native_control_stream")?,
                    false,
                    Some(delivery),
                    trial,
                    plan,
                )?;
                if let Some(rows) = independent.get(&trial.id) {
                    service_trials.insert(trial.id);
                    service_series(rows, local.get(&source).unwrap(), plan, &mut samples)?;
                } else if trial.outcome == Outcome::Complete {
                    return Err("poisson_missing_independent_service_trial");
                }
                censored |= trial.outcome != Outcome::Complete;
            }
            (Hypothesis::H1, Some(source), None, Some(delivery))
                if plan.native_variant == NativeVariant::Insertion
                    && trial.sender_control_stream.is_none()
                    && trial.receiver_control_stream.is_none() =>
            {
                if !sources.insert(source) || !receivers.insert(delivery) {
                    return Err("poisson_duplicate_or_reused_stream");
                }
                let source_rows = local.get(&source).ok_or("poisson_missing_source_stream")?;
                super::insertion::series(
                    source_rows,
                    peer.get(&delivery)
                        .ok_or("poisson_missing_delivery_stream")?,
                    trial,
                    plan,
                    &mut samples,
                )?;
                if let Some(rows) = independent.get(&trial.id) {
                    service_trials.insert(trial.id);
                    service_series(rows, source_rows, plan, &mut samples)?;
                } else if trial.outcome == Outcome::Complete {
                    return Err("poisson_missing_independent_service_trial");
                }
                censored |= trial.outcome != Outcome::Complete;
            }
            (Hypothesis::H1, None, None, None) if trial.outcome != Outcome::Complete => {
                // A preflight/TLS refusal never invents a UDP owner/collector.
                // Preserve every actually opened native operation stream.
                let sender = trial
                    .sender_control_stream
                    .ok_or("poisson_native_sender_control_missing")?;
                if !sources.insert(sender) {
                    return Err("poisson_duplicate_or_reused_stream");
                }
                native_control(
                    local
                        .get(&sender)
                        .ok_or("poisson_missing_native_control_stream")?,
                    true,
                    None,
                    trial,
                    plan,
                )?;
                if let Some(receiver) = trial.receiver_control_stream {
                    if !receivers.insert(receiver) {
                        return Err("poisson_duplicate_or_reused_stream");
                    }
                    native_control(
                        peer.get(&receiver)
                            .ok_or("poisson_missing_native_control_stream")?,
                        false,
                        None,
                        trial,
                        plan,
                    )?;
                }
                censored = true;
            }
            (Hypothesis::H0, None, None, None)
                if trial.sender_control_stream.is_none()
                    && trial.receiver_control_stream.is_none() => {}
            _ => return Err("poisson_foreign_hypothesis_stream_link"),
        }
        let capture = capture_by_id
            .get(&trial.id)
            .ok_or("poisson_missing_capture_trial")?;
        if capture.carrier_sha256 != plan.carrier_sha256
            || !hash(&capture.retained_capture_sha256)
            || !captures.insert(&capture.retained_capture_sha256)
            || capture.start_ns != 0
            || capture.end_ns != plan.capture_duration_ns
            || capture.dropped_packets != 0
        {
            return Err("poisson_same_carrier_capture_binding_or_interval");
        }
        total_packets = total_packets
            .checked_add(capture.packets.len())
            .ok_or("poisson_capture_event_cap")?;
        if total_packets > super::super::MAX_SAMPLES {
            return Err("poisson_capture_event_cap");
        }
        super::pcap::verify(capture)?;
        if capture
            .packets
            .iter()
            .any(|p| p.at_ns < capture.start_ns || p.at_ns > capture.end_ns || p.bytes == 0)
            || capture.packets.windows(2).any(|w| w[0].at_ns > w[1].at_ns)
        {
            return Err("poisson_capture_packet_clock_or_size");
        }
        let bin = plan
            .packet_count_edges
            .partition_point(|&edge| edge < capture.packets.len() as u64);
        let outcome = match trial.outcome {
            Outcome::Complete => 0,
            Outcome::Incomplete => 1,
            Outcome::Aborted => 2,
        };
        let hypothesis = usize::from(trial.hypothesis == Hypothesis::H1);
        trials_per_arm[hypothesis] += 1;
        counts[hypothesis][outcome * (plan.packet_count_edges.len() + 1) + bin] += 1;
    }
    if sources.len() != local.len() || receivers.len() != peer.len() {
        return Err("poisson_unlisted_failed_or_foreign_stream_population");
    }
    if service_trials.len() != independent.len() {
        return Err("poisson_foreign_independent_service_trial");
    }
    if trials_per_arm != [plan.h0_trials, plan.h1_trials] {
        return Err("poisson_frozen_hypothesis_population_mismatch");
    }
    // Right-censoring is not silently converted to an IID completed-service
    // sample. A future registered censoring-aware estimator is a different plan.
    if censored {
        return Err("poisson_censored_source_or_service_population_requires_registered_estimator");
    }
    let source = exponential(&mut samples.intervals, plan.source_rate_pps, plan)?;
    let service = exponential(&mut samples.services, plan.service_rate_pps, plan)?;
    let n = [
        counts[0].iter().sum::<u64>() as f64,
        counts[1].iter().sum::<u64>() as f64,
    ];
    if n.contains(&0.0) {
        return Err("poisson_same_carrier_h0_h1_population_missing");
    }
    // Union-Hoeffding per cell and arm, family alpha/3. TV error <=
    // k/2*(r0+r1). These are independent trial features, NOT correlated packets.
    let log = (12.0 * bins as f64 / plan.alpha).ln();
    let precision = bins as f64 * 0.5 * ((log / (2.0 * n[0])).sqrt() + (log / (2.0 * n[1])).sqrt());
    if precision > plan.tv_precision {
        return Err("poisson_preregistered_same_carrier_precision_not_reached");
    }
    let tv = counts[0]
        .iter()
        .zip(&counts[1])
        .map(|(&a, &b)| (a as f64 / n[0] - b as f64 / n[1]).abs())
        .sum::<f64>()
        * 0.5;
    if tv + precision > plan.max_feature_tv {
        return Err("poisson_same_carrier_feature_tv_outside_plan");
    }
    Ok(Diagnostic {
        source,
        service,
        h0_trials: n[0] as u64,
        h1_trials: n[1] as u64,
        feature_tv: tv,
        feature_tv_upper: tv + precision,
        feature_tv_precision: precision,
        service_scope: "independent_fifo_busy_service_exponential_cdf_not_proof_of_iid_mm1",
        packet_scope: "independent_trial_packet_count_and_terminal_outcome_not_full_flow_tv",
        independent_service_sha256: format!(
            "{:x}",
            Sha256::digest(experiment.independent_service_jsonl.as_bytes())
        ),
        retained_capture_sha256: experiment
            .captures
            .iter()
            .map(|c| c.retained_capture_sha256.clone())
            .collect(),
    })
}
