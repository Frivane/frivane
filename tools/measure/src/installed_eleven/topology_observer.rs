//! Offline laboratory evidence only; no probes, service actions, clocks or RNG.
//! A successful consistency check is NOT installed acceptance or precision.

use aegis_core::{
    research_topology::{GraphInput, LiveDependencyPolicy, LivePruneStage},
    routing_export::{Phase, Record, RoutingEvent, Work},
};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Check<T> = Result<T, &'static str>;
const LIMIT: usize = 16 * 1024 * 1024;
const SNAPSHOT_DOMAIN: &[u8] = b"aegis.lab-topology.snapshot.v1\0";
const OBSERVER_DOMAIN: &[u8] = b"aegis.lab-topology.observer.v1\0";

/// Supplied by the common custody/preregistration verifier, NOT the evidence.
/// This API deliberately does not interpret a power plan or grant `pass`.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Contract {
    pub operator_key: [u8; 32],
    pub observer_key: [u8; 32],
    pub run_id: String,
    pub work: Work,
    pub preregistration_sha256: String,
    pub private_mapping_sha256: String,
    pub capture_sha256: String,
    pub inventory_sha256: String,
    pub capture_begin_unix: u64,
    pub capture_end_unix: u64,
    pub now_unix: u64,
    pub maximum_snapshot_age_secs: u64,
    pub minimum_snapshot_serial: u64,
    pub maximum_clock_error_ns: u64,
    /// Exact complete trial population frozen before capture, including controls.
    pub trials: Vec<TrialSpec>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrialSpec {
    pub id: u64,
    pub kind: FaultKind,
    pub failed_a: Vec<u32>,
    pub failed_b: Vec<u32>,
    pub control_endpoint: usize,
    pub begin_ns: u64,
    pub end_ns: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FaultKind {
    SingleNode,
    Anchor,
    Correlated,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Signed<T> {
    pub body: T,
    /// Exactly 64 Ed25519 signature bytes (JSON integer array).
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence {
    pub snapshot: Signed<Snapshot>,
    pub observation: Signed<Observation>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub version: u8,
    pub serial: u64,
    pub run_id: String,
    pub work: Work,
    pub preregistration_sha256: String,
    pub private_mapping_sha256: String,
    pub graph_sha256: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub topology: LabTopology,
}

/// Only opaque commitments leave the private mapping. The coordinator retains
/// EndpointId -> unit -> machine/process/listener inventory privately.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LabTopology {
    pub members_a: Vec<Member>,
    pub members_b: Vec<Member>,
    pub endpoint_unit_sha256: Vec<String>,
    pub shared_target: String,
    pub shared_members_sha256: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Member {
    pub node: u32,
    pub unit_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub version: u8,
    pub run_id: String,
    pub work: Work,
    pub preregistration_sha256: String,
    pub snapshot_sha256: String,
    pub routing_sha256: String,
    pub capture_sha256: String,
    pub inventory_sha256: String,
    /// All observer/action/listener timestamps use one mapped clock domain.
    pub clock: ClockMap,
    pub capture_begin_ns: u64,
    pub capture_end_ns: u64,
    pub listener_population_complete: bool,
    pub trials: Vec<Trial>,
    /// Entire attempted population, not just successful connections.
    pub dials: Vec<Dial>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClockMap {
    pub routing_origin_ns: u64,
    pub observer_origin_ns: u64,
    pub error_ns: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Trial {
    pub spec: TrialSpec,
    pub stop: Action,
    pub start: Action,
    /// Exact affected membership before stop, while stopped and after recovery.
    pub membership: [Vec<String>; 3],
    pub before: Frame,
    pub outage: Frame,
    pub recovered: Frame,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Action {
    pub requested_ns: u64,
    pub completed_ns: u64,
    pub succeeded: bool,
    /// Target digest for correlated fault, service digest otherwise.
    pub unit_sha256: String,
    pub systemd_evidence_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Frame {
    pub begin_ns: u64,
    pub end_ns: u64,
    pub endpoints: Vec<EndpointProbe>,
    pub layers: [LayerObservation; 2],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointProbe {
    pub endpoint: usize,
    pub outcome: ProbeOutcome,
    pub outbound_bytes: u64,
    pub inbound_bytes: u64,
    pub listener_present: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProbeOutcome {
    Replied,
    Refused,
    Unfinished,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LayerObservation {
    pub nodes: Vec<NodeProbe>,
    /// Exactly every declared edge, including unreachable and unfinished probes.
    pub edges: Vec<EdgeProbe>,
    /// Every ordered non-self pair, not only reachable pairs.
    pub distances: Vec<DistanceProbe>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeProbe {
    pub node: u32,
    /// Observed service-manager MainPID, retained privately with its evidence.
    pub main_pid: u32,
    pub service_active: bool,
    pub listener_present: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EdgeProbe {
    pub nodes: [u32; 2],
    pub reachable: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DistanceProbe {
    pub from: u32,
    pub to: u32,
    pub completed: bool,
    /// None means measured unreachable, NOT absent or unfinished.
    pub hops: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dial {
    pub context: u64,
    pub attempt: u64,
    pub endpoint: usize,
    pub begin_ns: u64,
    pub end_ns: u64,
    pub outcome: ProbeOutcome,
    pub outbound_bytes: u64,
    pub inbound_bytes: u64,
}

/// Safe summary: no addresses, service mapping, payload, or acceptance boolean.
#[derive(Debug, Serialize)]
pub(crate) struct CheckedObservation {
    pub trials: usize,
    pub dials: usize,
    pub graph_sha256: String,
    /// Trial order, before/outage/recovery, then A/B.
    pub metrics: Vec<[Metrics; 2]>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Metrics {
    pub component_sizes: Vec<usize>,
    pub largest_component: Vec<u32>,
    pub reachable_ordered_pairs: u64,
    pub distance_sum: u64,
    pub mean_reachable_distance: Option<f64>,
    pub efficiency_original_denominator: f64,
}

pub(crate) fn parse_evidence(bytes: &[u8]) -> Check<Evidence> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err("topology_observer_size");
    }
    super::super::strict_json::from_slice(bytes).map_err(|_| "topology_observer_schema")
}

pub(crate) fn signing_message<T: Serialize>(domain: &[u8], body: &T) -> Check<Vec<u8>> {
    let mut bytes = domain.to_vec();
    bytes.extend(serde_json::to_vec(body).map_err(|_| "topology_observer_schema")?);
    Ok(bytes)
}

fn verify<T: Serialize>(signed: &Signed<T>, domain: &[u8], key: &[u8; 32]) -> Check<()> {
    if signed.signature.len() != 64 {
        return Err("topology_observer_signature");
    }
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&signing_message(domain, &signed.body)?, &signed.signature)
        .map_err(|_| "topology_observer_signature")
}

fn hash(bytes: &[u8]) -> String {
    super::super::digest(bytes)
}

fn hash_ok(value: &str) -> bool {
    super::super::hash_valid(value)
}

fn unique<T: Ord + Copy>(values: &[T]) -> Check<BTreeSet<T>> {
    let set: BTreeSet<_> = values.iter().copied().collect();
    if set.len() != values.len() {
        return Err("topology_duplicate_population");
    }
    Ok(set)
}

fn target_ok(target: &str) -> bool {
    target.starts_with("aegis-lab-")
        && target.ends_with(".target")
        && (18..=96).contains(&target.len())
        && target[..target.len() - 7]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn topology(snapshot: &Snapshot, policy: &LiveDependencyPolicy) -> Check<()> {
    let lab = &snapshot.topology;
    if !target_ok(&lab.shared_target)
        || lab.endpoint_unit_sha256.len() != policy.endpoint_nodes.len()
    {
        return Err("topology_lab_mapping");
    }
    let mut units = BTreeSet::new();
    for (members, graph) in [(&lab.members_a, &policy.a), (&lab.members_b, &policy.b)] {
        if members.len() != graph.nodes.len()
            || unique(&members.iter().map(|m| m.node).collect::<Vec<_>>())? != unique(&graph.nodes)?
        {
            return Err("topology_lab_mapping");
        }
        for member in members {
            if !hash_ok(&member.unit_sha256) || !units.insert(&member.unit_sha256) {
                return Err("topology_lab_mapping");
            }
        }
    }
    for (node, unit) in policy.endpoint_nodes.iter().zip(&lab.endpoint_unit_sha256) {
        if !lab
            .members_a
            .iter()
            .any(|m| m.node == *node && m.unit_sha256 == *unit)
        {
            return Err("topology_endpoint_identity");
        }
    }
    let shared: BTreeSet<_> = lab.shared_members_sha256.iter().collect();
    if shared.len() != lab.shared_members_sha256.len()
        || shared.len() < 2
        || !shared.is_subset(&units)
    {
        return Err("topology_shared_membership");
    }
    if snapshot.work == Work::CatastrophicCascade
        && (policy.a.nodes.len() < 3
            || policy.a.edges.len() < 2
            || policy.b.edges.len() < 2
            || ![&lab.members_a, &lab.members_b]
                .iter()
                .all(|ms| ms.iter().any(|m| shared.contains(&m.unit_sha256))))
    {
        return Err("topology_trivial_cascade");
    }
    Ok(())
}

/// Independent component/BFS implementation: intentionally does NOT call
/// Graph::measure, Interdependent::prune or PreparedLiveDependency::trace.
fn components(nodes: &BTreeSet<u32>, edges: &[[u32; 2]]) -> Vec<Vec<u32>> {
    let mut unseen = nodes.clone();
    let mut result = Vec::new();
    while let Some(&first) = unseen.first() {
        unseen.remove(&first);
        let mut queue = VecDeque::from([first]);
        let mut group = vec![first];
        while let Some(node) = queue.pop_front() {
            for &[a, b] in edges {
                let next = if a == node {
                    b
                } else if b == node {
                    a
                } else {
                    continue;
                };
                if unseen.remove(&next) {
                    queue.push_back(next);
                    group.push(next);
                }
            }
        }
        group.sort_unstable();
        result.push(group);
    }
    result.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    result
}

fn layer(observed: &LayerObservation, graph: &GraphInput, failed: &[u32]) -> Check<Metrics> {
    let all = unique(&graph.nodes)?;
    let failed = unique(failed)?;
    if !failed.is_subset(&all)
        || observed.nodes.len() != all.len()
        || unique(&observed.nodes.iter().map(|p| p.node).collect::<Vec<_>>())? != all
    {
        return Err("topology_node_population");
    }
    let alive: BTreeSet<_> = all.difference(&failed).copied().collect();
    for node in &observed.nodes {
        if node.service_active != alive.contains(&node.node)
            || node.listener_present != alive.contains(&node.node)
            || (node.main_pid > 0) != alive.contains(&node.node)
        {
            return Err("topology_service_listener_mismatch");
        }
    }
    let canonical = |[a, b]: [u32; 2]| [a.min(b), a.max(b)];
    let expected = unique(
        &graph
            .edges
            .iter()
            .copied()
            .map(canonical)
            .collect::<Vec<_>>(),
    )?;
    if observed.edges.len() != expected.len()
        || unique(
            &observed
                .edges
                .iter()
                .map(|p| canonical(p.nodes))
                .collect::<Vec<_>>(),
        )? != expected
    {
        return Err("topology_edge_population");
    }
    let mut measured_edges = Vec::new();
    for edge in &observed.edges {
        let reachable = edge.reachable.ok_or("topology_unfinished_edge_probe")?;
        if reachable != (alive.contains(&edge.nodes[0]) && alive.contains(&edge.nodes[1])) {
            return Err("topology_realized_edge_mismatch");
        }
        if reachable {
            measured_edges.push(edge.nodes);
        }
    }
    if observed.distances.len() != all.len() * all.len().saturating_sub(1) {
        return Err("topology_distance_population");
    }
    let mut seen = BTreeSet::new();
    let mut pair_count = 0;
    let mut distance_sum = 0;
    let mut inverse_sum = 0.0;
    for probe in &observed.distances {
        if probe.from == probe.to
            || !all.contains(&probe.from)
            || !all.contains(&probe.to)
            || !seen.insert((probe.from, probe.to))
        {
            return Err("topology_distance_population");
        }
        if !probe.completed {
            return Err("topology_unfinished_distance_probe");
        }
        let mut distances = BTreeMap::new();
        let mut queue = VecDeque::new();
        if alive.contains(&probe.from) {
            distances.insert(probe.from, 0u32);
            queue.push_back(probe.from);
        }
        while let Some(node) = queue.pop_front() {
            let next_distance = distances[&node] + 1;
            for &[a, b] in &measured_edges {
                let next = if node == a {
                    b
                } else if node == b {
                    a
                } else {
                    continue;
                };
                if let std::collections::btree_map::Entry::Vacant(entry) = distances.entry(next) {
                    entry.insert(next_distance);
                    queue.push_back(next);
                }
            }
        }
        if probe.hops != distances.get(&probe.to).copied() {
            return Err("topology_measured_distance_mismatch");
        }
        if let Some(hops) = probe.hops {
            pair_count += 1;
            distance_sum += u64::from(hops);
            inverse_sum += 1.0 / f64::from(hops);
        }
    }
    let groups = components(&alive, &measured_edges);
    Ok(Metrics {
        component_sizes: groups.iter().map(Vec::len).collect(),
        largest_component: groups.first().cloned().unwrap_or_default(),
        reachable_ordered_pairs: pair_count,
        distance_sum,
        mean_reachable_distance: (pair_count > 0).then(|| distance_sum as f64 / pair_count as f64),
        efficiency_original_denominator: inverse_sum / (all.len() * (all.len() - 1)) as f64,
    })
}

fn propagate(a: &mut BTreeSet<u32>, b: &mut BTreeSet<u32>, pairs: &[[u32; 2]]) {
    for &[x, y] in pairs {
        if !a.contains(&x) || !b.contains(&y) {
            a.remove(&x);
            b.remove(&y);
        }
    }
}

type ReferenceTrace = (Vec<usize>, [bool; 2], Vec<LivePruneStage>);

pub(super) fn reference(
    policy: &LiveDependencyPolicy,
    eligible: &[usize],
) -> Check<ReferenceTrace> {
    if unique(eligible)?
        .iter()
        .any(|&id| id >= policy.endpoint_nodes.len())
    {
        return Err("topology_eligible_identity");
    }
    let mut a = unique(&policy.a.nodes)?;
    let mut b = unique(&policy.b.nodes)?;
    for id in &policy.unavailable_a {
        a.remove(id);
    }
    for id in &policy.unavailable_b {
        b.remove(id);
    }
    for (id, node) in policy.endpoint_nodes.iter().enumerate() {
        if !eligible.contains(&id) {
            a.remove(node);
        }
    }
    propagate(&mut a, &mut b, &policy.dependency_pairs);
    let mut stages = Vec::new();
    for _ in 0..=policy.a.nodes.len() {
        let before_cycle = (a.clone(), b.clone());
        for which in ['A', 'B'] {
            let before = (a.clone(), b.clone());
            let (set, edges) = if which == 'A' {
                (&mut a, &policy.a.edges)
            } else {
                (&mut b, &policy.b.edges)
            };
            *set = components(set, edges)
                .first()
                .into_iter()
                .flatten()
                .copied()
                .collect();
            propagate(&mut a, &mut b, &policy.dependency_pairs);
            stages.push(LivePruneStage {
                layer: which,
                surviving_a: a.iter().copied().collect(),
                surviving_b: b.iter().copied().collect(),
                removed_a: before.0.difference(&a).copied().collect(),
                removed_b: before.1.difference(&b).copied().collect(),
            });
        }
        if before_cycle == (a.clone(), b.clone()) {
            let anchors = [a.contains(&policy.anchor_a), b.contains(&policy.anchor_b)];
            let admitted = eligible
                .iter()
                .copied()
                .filter(|&id| anchors == [true, true] && a.contains(&policy.endpoint_nodes[id]))
                .collect();
            return Ok((admitted, anchors, stages));
        }
    }
    Err("topology_fixed_point_bound")
}

fn affected(spec: &TrialSpec, lab: &LabTopology) -> Vec<String> {
    let mut units: Vec<_> = [
        (&spec.failed_a, &lab.members_a),
        (&spec.failed_b, &lab.members_b),
    ]
    .into_iter()
    .flat_map(|(failed, members)| {
        members
            .iter()
            .filter(|m| failed.contains(&m.node))
            .map(|m| m.unit_sha256.clone())
    })
    .collect();
    units.sort();
    units
}

fn frame(
    frame: &Frame,
    spec: &TrialSpec,
    outage: bool,
    policy: &LiveDependencyPolicy,
) -> Check<[Metrics; 2]> {
    if frame.begin_ns >= frame.end_ns
        || frame.begin_ns < spec.begin_ns
        || frame.end_ns > spec.end_ns
    {
        return Err("topology_frame_interval");
    }
    if frame.endpoints.len() != policy.endpoint_nodes.len()
        || unique(
            &frame
                .endpoints
                .iter()
                .map(|p| p.endpoint)
                .collect::<Vec<_>>(),
        )? != (0..policy.endpoint_nodes.len()).collect()
    {
        return Err("topology_endpoint_population");
    }
    for probe in &frame.endpoints {
        let alive = !outage
            || !spec
                .failed_a
                .contains(&policy.endpoint_nodes[probe.endpoint]);
        match probe.outcome {
            ProbeOutcome::Unfinished => return Err("topology_unfinished_endpoint_probe"),
            ProbeOutcome::Replied
                if alive
                    && probe.listener_present
                    && probe.outbound_bytes > 0
                    && probe.inbound_bytes > 0 => {}
            ProbeOutcome::Refused
                if !alive && !probe.listener_present && probe.inbound_bytes == 0 => {}
            _ => return Err("topology_reachability_mismatch"),
        }
    }
    let failed_a = if outage {
        spec.failed_a.as_slice()
    } else {
        &[]
    };
    let failed_b = if outage {
        spec.failed_b.as_slice()
    } else {
        &[]
    };
    Ok([
        layer(&frame.layers[0], &policy.a, failed_a)?,
        layer(&frame.layers[1], &policy.b, failed_b)?,
    ])
}

fn mapped(clock: &ClockMap, time: u64) -> Check<u64> {
    let value = i128::from(time) - i128::from(clock.routing_origin_ns)
        + i128::from(clock.observer_origin_ns);
    u64::try_from(value).map_err(|_| "topology_clock_mapping")
}

fn inside(time: u64, error: u64, begin: u64, end: u64) -> bool {
    time.checked_sub(error).is_some_and(|t| t >= begin)
        && time.checked_add(error).is_some_and(|t| t <= end)
}

fn check_routing(
    policy: &LiveDependencyPolicy,
    records: &[&Record],
    observation: &Observation,
) -> Check<()> {
    let clock = &observation.clock;
    let mut contexts = BTreeSet::new();
    let mut prerank = BTreeSet::new();
    let mut admissions = BTreeMap::new();
    let mut attempts = BTreeMap::new();
    let mut outcomes = BTreeSet::new();
    let mut frames_seen = BTreeSet::new();
    let mut dial_keys = BTreeMap::new();
    for dial in &observation.dials {
        if dial.endpoint >= policy.endpoint_nodes.len()
            || dial.begin_ns > dial.end_ns
            || dial.begin_ns < observation.capture_begin_ns
            || dial.end_ns > observation.capture_end_ns
            || dial_keys
                .insert((dial.context, dial.attempt), dial)
                .is_some()
        {
            return Err("topology_dial_population");
        }
        if !observation
            .trials
            .iter()
            .any(|t| dial.begin_ns >= t.spec.begin_ns && dial.end_ns <= t.spec.end_ns)
        {
            return Err("topology_unplanned_dial");
        }
        for trial in &observation.trials {
            if dial.end_ns >= trial.outage.begin_ns && dial.begin_ns <= trial.start.completed_ns {
                let eligible: Vec<_> = policy
                    .endpoint_nodes
                    .iter()
                    .enumerate()
                    .filter_map(|(id, node)| (!trial.spec.failed_a.contains(node)).then_some(id))
                    .collect();
                if !reference(policy, &eligible)?.0.contains(&dial.endpoint) {
                    return Err("topology_excluded_or_anchor_loss_dial");
                }
            }
        }
        match dial.outcome {
            ProbeOutcome::Unfinished => return Err("topology_unfinished_dial"),
            ProbeOutcome::Replied if dial.outbound_bytes > 0 && dial.inbound_bytes > 0 => (),
            ProbeOutcome::Refused if dial.inbound_bytes == 0 => (),
            _ => return Err("topology_dial_delivery"),
        }
    }
    for record in records {
        let time = mapped(clock, record.monotonic_ns)?;
        if !inside(
            time,
            clock.error_ns,
            observation.capture_begin_ns,
            observation.capture_end_ns,
        ) {
            return Err("topology_capture_interval");
        }
        if let RoutingEvent::Context { pool, .. } = &record.observation {
            if !contexts.insert(record.context)
                || unique(pool)? != (0..policy.endpoint_nodes.len()).collect()
            {
                return Err("topology_context_population");
            }
            continue;
        }
        if !contexts.contains(&record.context) {
            return Err("topology_missing_context");
        }
        match &record.observation {
            RoutingEvent::Connectivity {
                phase,
                graph_sha256,
                attested,
                eligible,
                admitted,
                anchors,
                stages,
            } => {
                let graph = aegis_core::research_topology::canonical_graph_digest(policy)
                    .map_err(|_| "topology_graph_policy")?;
                let expected_hash: String = graph.0.iter().map(|b| format!("{b:02x}")).collect();
                if !attested || graph_sha256 != &expected_hash {
                    return Err("topology_unattested_decision");
                }
                let expected = reference(policy, eligible)?;
                if (&expected.0, expected.1, &expected.2) != (admitted, *anchors, stages) {
                    return Err("topology_independent_stage_or_anchor_law");
                }
                for (trial_index, trial) in observation.trials.iter().enumerate() {
                    for (frame_index, frame) in [&trial.before, &trial.outage, &trial.recovered]
                        .into_iter()
                        .enumerate()
                    {
                        if inside(time, clock.error_ns, frame.begin_ns, frame.end_ns) {
                            let expected_eligible: BTreeSet<_> = policy
                                .endpoint_nodes
                                .iter()
                                .enumerate()
                                .filter_map(|(id, node)| {
                                    (frame_index != 1 || !trial.spec.failed_a.contains(node))
                                        .then_some(id)
                                })
                                .collect();
                            if unique(eligible)? != expected_eligible {
                                return Err("topology_observed_failure_admission_mismatch");
                            }
                            if *phase == Phase::PreRank {
                                frames_seen.insert((trial_index, frame_index));
                            }
                        }
                    }
                }
                match phase {
                    Phase::PreRank => {
                        // A later narrowing invalidates an older attempt ticket.
                        admissions.remove(&record.context);
                        prerank.insert(record.context);
                    }
                    Phase::PreAttempt => {
                        if !prerank.contains(&record.context) {
                            return Err("topology_missing_prerank");
                        }
                        admissions.insert(record.context, admitted.clone());
                    }
                }
            }
            RoutingEvent::Attempt { endpoint, attempt } => {
                if !admissions
                    .remove(&record.context)
                    .is_some_and(|ids| ids.contains(endpoint))
                {
                    return Err("topology_excluded_or_anchor_loss_dial");
                }
                let key = (record.context, *attempt);
                let dial = dial_keys
                    .get(&key)
                    .ok_or("topology_missing_listener_dial")?;
                if dial.endpoint != *endpoint
                    || time
                        .checked_add(clock.error_ns)
                        .is_none_or(|t| t > dial.begin_ns)
                    || attempts.insert(key, *endpoint).is_some()
                {
                    return Err("topology_attempt_listener_mismatch");
                }
            }
            RoutingEvent::Outcome {
                endpoint,
                attempt,
                outbound,
                inbound,
                ..
            } => {
                let key = (record.context, *attempt);
                if attempts.get(&key) != Some(endpoint) || !outcomes.insert(key) {
                    return Err("topology_foreign_or_duplicate_outcome");
                }
                let dial = dial_keys[&key];
                if time
                    .checked_sub(clock.error_ns)
                    .is_none_or(|t| t < dial.end_ns)
                    || *inbound != (dial.outcome == ProbeOutcome::Replied)
                    || (*inbound && !outbound)
                    || (*outbound && dial.outbound_bytes == 0)
                {
                    return Err("topology_outcome_listener_mismatch");
                }
            }
            RoutingEvent::Evidence {
                endpoint, attempt, ..
            } => {
                if attempts.get(&(record.context, *attempt)) != Some(endpoint) {
                    return Err("topology_foreign_late_evidence");
                }
            }
            _ => return Err("topology_foreign_event"),
        }
    }
    if outcomes.len() != attempts.len() || attempts.len() != dial_keys.len() {
        return Err("topology_incomplete_attempt_population");
    }
    if frames_seen.len() != observation.trials.len() * 3 {
        return Err("topology_missing_frame_decisions");
    }
    for trial in &observation.trials {
        if !observation.dials.iter().any(|d| {
            d.outcome == ProbeOutcome::Refused
                && d.begin_ns >= trial.stop.completed_ns
                && d.end_ns <= trial.outage.end_ns
                && trial
                    .spec
                    .failed_a
                    .contains(&policy.endpoint_nodes[d.endpoint])
        }) {
            return Err("topology_missing_actual_outage_attempt");
        }
    }
    Ok(())
}

/// Finite consistency result only. The common acceptance core must separately
/// establish provenance/whole-capture custody, complete planned populations,
/// scientific precision, native observation-only equivalence and installed IDs.
pub(crate) fn check(
    contract: &Contract,
    policy: &LiveDependencyPolicy,
    routing_bytes: &[u8],
    evidence_bytes: &[u8],
) -> Check<CheckedObservation> {
    if !matches!(
        contract.work,
        Work::ErrorAndAttackTolerance | Work::CatastrophicCascade
    ) || contract.operator_key == contract.observer_key
        || contract.maximum_snapshot_age_secs == 0
        || contract.maximum_snapshot_age_secs > 7 * 24 * 60 * 60
        || contract.minimum_snapshot_serial == 0
        || contract.capture_begin_unix > contract.capture_end_unix
        || contract.capture_end_unix > contract.now_unix
        || contract.run_id.is_empty()
        || contract.run_id.len() > 128
        || ![
            &contract.preregistration_sha256,
            &contract.private_mapping_sha256,
            &contract.capture_sha256,
            &contract.inventory_sha256,
        ]
        .iter()
        .all(|h| hash_ok(h))
    {
        return Err("topology_invalid_trusted_contract");
    }
    policy
        .validate(policy.endpoint_nodes.len())
        .map_err(|_| "topology_graph_policy")?;
    // These experiments must observe actual faults, not edit a declared mask.
    if !policy.unavailable_a.is_empty() || !policy.unavailable_b.is_empty() {
        return Err("topology_declared_failure_substitution");
    }
    let evidence = parse_evidence(evidence_bytes)?;
    verify(&evidence.snapshot, SNAPSHOT_DOMAIN, &contract.operator_key)?;
    verify(
        &evidence.observation,
        OBSERVER_DOMAIN,
        &contract.observer_key,
    )?;
    let snapshot = &evidence.snapshot.body;
    let observed = &evidence.observation.body;
    if snapshot.version != 1
        || observed.version != 1
        || snapshot.work != contract.work
        || observed.work != contract.work
        || snapshot.run_id != contract.run_id
        || observed.run_id != contract.run_id
        || snapshot.preregistration_sha256 != contract.preregistration_sha256
        || observed.preregistration_sha256 != contract.preregistration_sha256
        || snapshot.private_mapping_sha256 != contract.private_mapping_sha256
        || observed.snapshot_sha256
            != hash(
                &serde_json::to_vec(&evidence.snapshot).map_err(|_| "topology_observer_schema")?,
            )
        || observed.routing_sha256 != hash(routing_bytes)
        || observed.capture_sha256 != contract.capture_sha256
        || observed.inventory_sha256 != contract.inventory_sha256
    {
        return Err("topology_custody_or_preregistration_binding");
    }
    if snapshot.serial < contract.minimum_snapshot_serial
        || snapshot.issued_unix > contract.capture_begin_unix
        || snapshot.expires_unix < contract.capture_end_unix
        || snapshot.expires_unix < contract.now_unix
        || snapshot.expires_unix <= snapshot.issued_unix
        || snapshot.expires_unix - snapshot.issued_unix > contract.maximum_snapshot_age_secs
        || contract.now_unix.saturating_sub(snapshot.issued_unix)
            > contract.maximum_snapshot_age_secs
    {
        return Err("topology_stale_or_replayed_snapshot");
    }
    let graph = aegis_core::research_topology::canonical_graph_digest(policy)
        .map_err(|_| "topology_graph_policy")?;
    let graph_sha256: String = graph.0.iter().map(|b| format!("{b:02x}")).collect();
    if snapshot.graph_sha256 != graph_sha256 {
        return Err("topology_graph_binding");
    }
    topology(snapshot, policy)?;
    if !observed.listener_population_complete
        || observed.capture_begin_ns >= observed.capture_end_ns
        || observed.clock.error_ns > contract.maximum_clock_error_ns
    {
        return Err("topology_listener_or_clock_custody");
    }
    if contract.trials.is_empty()
        || contract.trials.len() > 128
        || observed.trials.len() != contract.trials.len()
        || observed.dials.len() > 65_536
        || unique(&contract.trials.iter().map(|s| s.id).collect::<Vec<_>>())?.len()
            != contract.trials.len()
    {
        return Err("topology_trial_population");
    }
    let lab = &snapshot.topology;
    let mut previous_end = observed.capture_begin_ns;
    let mut kinds = [false; 3];
    let mut metrics = Vec::new();
    for (trial, spec) in observed.trials.iter().zip(&contract.trials) {
        if &trial.spec != spec
            || spec.begin_ns < previous_end
            || spec.end_ns > observed.capture_end_ns
            || spec.begin_ns >= spec.end_ns
            || spec.control_endpoint >= policy.endpoint_nodes.len()
            || spec
                .failed_a
                .contains(&policy.endpoint_nodes[spec.control_endpoint])
            || spec.failed_a.is_empty()
        {
            return Err("topology_trial_population");
        }
        previous_end = spec.end_ns;
        let affected = affected(spec, lab);
        let expected_action = match spec.kind {
            FaultKind::Correlated => {
                kinds[2] = true;
                let mut expected = lab.shared_members_sha256.clone();
                expected.sort();
                if affected != expected || spec.failed_b.is_empty() {
                    return Err("topology_common_cause_membership");
                }
                hash(lab.shared_target.as_bytes())
            }
            FaultKind::SingleNode | FaultKind::Anchor => {
                kinds[usize::from(spec.kind == FaultKind::Anchor)] = true;
                if affected.len() != 1
                    || spec.failed_a.len() != 1
                    || !spec.failed_b.is_empty()
                    || (spec.kind == FaultKind::Anchor) != spec.failed_a.contains(&policy.anchor_a)
                {
                    return Err("topology_single_node_or_anchor_control");
                }
                affected[0].clone()
            }
        };
        if trial.membership.iter().any(|m| m != &affected)
            || trial.before.end_ns >= trial.stop.requested_ns
            || trial.stop.completed_ns >= trial.outage.begin_ns
            || trial.outage.end_ns >= trial.start.requested_ns
            || trial.start.completed_ns >= trial.recovered.begin_ns
        {
            return Err("topology_action_order_or_membership");
        }
        for action in [&trial.stop, &trial.start] {
            if !action.succeeded
                || action.requested_ns > action.completed_ns
                || action.unit_sha256 != expected_action
                || !hash_ok(&action.systemd_evidence_sha256)
            {
                return Err("topology_action_custody");
            }
        }
        metrics.push(frame(&trial.before, spec, false, policy)?);
        metrics.push(frame(&trial.outage, spec, true, policy)?);
        metrics.push(frame(&trial.recovered, spec, false, policy)?);
    }
    if !kinds[0]
        || !kinds[1]
        || (contract.work == Work::CatastrophicCascade && !kinds[2])
        || (contract.work == Work::ErrorAndAttackTolerance && kinds[2])
    {
        return Err("topology_missing_or_foreign_fault_control");
    }
    let records = super::super::routing::parse(
        routing_bytes,
        &[
            Work::NonStationaryBandits,
            Work::ErrorAndAttackTolerance,
            Work::CatastrophicCascade,
        ],
    )?;
    let records: Vec<_> = records.iter().filter(|r| r.work == contract.work).collect();
    check_routing(policy, &records, observed)?;
    Ok(CheckedObservation {
        trials: observed.trials.len(),
        dials: observed.dials.len(),
        graph_sha256,
        metrics,
    })
}

#[cfg(test)]
#[path = "topology_observer_tests.rs"]
mod tests;
