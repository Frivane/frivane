//! Conditional admission against an operator-declared dependency graph.
//! This only narrows an already admitted pool. It never discovers nodes, proves
//! reachability, authorizes a target or substitutes for transport policy.
//! Freshness and the operator signature live in `research_topology_snapshot`.
//! This admission does not read a key or a clock; a missing snapshot policy
//! leaves the narrowing below unchanged.
use super::{Graph, GraphInput, Interdependent, ModelError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_LIVE_NODES: usize = 32;
pub const MAX_LIVE_EDGES: usize = 128;
pub const MAX_LIVE_ENDPOINTS: usize = 16;

/// Observed directly at the live kernel's half-cycle callback, not a second replay.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LivePruneStage {
    pub layer: char,
    pub surviving_a: Vec<u32>,
    pub surviving_b: Vec<u32>,
    pub removed_a: Vec<u32>,
    pub removed_b: Vec<u32>,
}

pub struct LiveAdmissionTrace {
    pub admitted: Vec<usize>,
    pub anchors: [bool; 2],
    pub stages: Vec<LivePruneStage>,
}

/// Immutable checked adjacency and canonical pool mapping, prepared outside
/// the learner lock. Admission only narrows the supplied hard eligibility.
#[derive(Clone, Debug)]
pub struct PreparedLiveDependency {
    system: Interdependent,
    endpoint_nodes: Vec<usize>,
    anchor_a: usize,
    anchor_b: usize,
    initial_a: Vec<bool>,
    initial_b: Vec<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LiveDependencyPolicy {
    pub a: GraphInput,
    pub b: GraphInput,
    pub dependency_pairs: Vec<[u32; 2]>,
    /// Exactly one unique A node per numeric endpoint, in public pool order.
    pub endpoint_nodes: Vec<u32>,
    /// The operator requires both anchors to survive the declared cascade.
    pub anchor_a: u32,
    pub anchor_b: u32,
    #[serde(default)]
    pub unavailable_a: Vec<u32>,
    #[serde(default)]
    pub unavailable_b: Vec<u32>,
}

impl LiveDependencyPolicy {
    pub fn validate(&self, endpoint_count: usize) -> Result<(), ModelError> {
        self.prepare(endpoint_count).map(|_| ())
    }

    pub fn prepare(&self, endpoint_count: usize) -> Result<PreparedLiveDependency, ModelError> {
        let system = self.checked_system(endpoint_count)?;
        let prepared = PreparedLiveDependency {
            endpoint_nodes: self
                .endpoint_nodes
                .iter()
                .map(|id| system.a.ids.binary_search(id).expect("checked endpoint"))
                .collect(),
            anchor_a: system
                .a
                .ids
                .binary_search(&self.anchor_a)
                .expect("checked anchor"),
            anchor_b: system
                .b
                .ids
                .binary_search(&self.anchor_b)
                .expect("checked anchor"),
            initial_a: system.a.survivors(&self.unavailable_a)?,
            initial_b: system.b.survivors(&self.unavailable_b)?,
            system,
        };
        Ok(prepared)
    }

    fn checked_system(&self, endpoint_count: usize) -> Result<Interdependent, ModelError> {
        if !(2..=MAX_LIVE_ENDPOINTS).contains(&endpoint_count)
            || self.endpoint_nodes.len() != endpoint_count
            || [self.a.nodes.len(), self.b.nodes.len()]
                .into_iter()
                .any(|n| n == 0 || n > MAX_LIVE_NODES)
            || [self.a.edges.len(), self.b.edges.len()]
                .into_iter()
                .any(|n| n > MAX_LIVE_EDGES)
            || self.dependency_pairs.len() > MAX_LIVE_NODES
        {
            return Err(ModelError("live dependency bounds"));
        }
        let a = Graph::new(self.a.clone())?;
        let b = Graph::new(self.b.clone())?;
        if !a.nodes().contains(&self.anchor_a) || !b.nodes().contains(&self.anchor_b) {
            return Err(ModelError("unknown live dependency anchor"));
        }
        let mut mapped = BTreeSet::new();
        for &node in &self.endpoint_nodes {
            if !a.nodes().contains(&node) || !mapped.insert(node) {
                return Err(ModelError("unknown/duplicate live endpoint node"));
            }
        }
        // prepare checks declared failures independently before any eligibility
        // merging, which must not hide duplicate declarations.
        Interdependent::new(a, b, &self.dependency_pairs)
    }

    /// `eligible` must already reflect authorization, transport hard blocks and
    /// the caller's bounded pre-auth outage state. Output preserves its order.
    /// An excluded endpoint is removed from the declared graph, then the same
    /// bounded connectivity/dependency fixed point used by the analysis runs.
    pub fn admit(
        &self,
        endpoint_count: usize,
        eligible: &[usize],
    ) -> Result<Vec<usize>, ModelError> {
        self.prepare(endpoint_count)?.admit(eligible)
    }
}

impl PreparedLiveDependency {
    /// Output preserves caller order; duplicate or unknown eligibility refuses.
    pub fn admit(&self, eligible: &[usize]) -> Result<Vec<usize>, ModelError> {
        self.admit_observed(eligible, false, |_| {})
            .map(|(admitted, _)| admitted)
    }

    pub fn trace(&self, eligible: &[usize]) -> Result<LiveAdmissionTrace, ModelError> {
        let mut stages = Vec::new();
        let (admitted, anchors) =
            self.admit_observed(eligible, true, |stage| stages.push(stage))?;
        Ok(LiveAdmissionTrace {
            admitted,
            anchors,
            stages,
        })
    }

    fn admit_observed(
        &self,
        eligible: &[usize],
        record_stages: bool,
        mut observe: impl FnMut(LivePruneStage),
    ) -> Result<(Vec<usize>, [bool; 2]), ModelError> {
        let endpoint_count = self.endpoint_nodes.len();
        if eligible.len() > endpoint_count {
            return Err(ModelError("live eligibility count"));
        }
        let mut permitted = [false; MAX_LIVE_ENDPOINTS];
        for &index in eligible {
            if index >= endpoint_count || permitted[index] {
                return Err(ModelError("unknown/duplicate eligible endpoint"));
            }
            permitted[index] = true;
        }
        let mut a = self.initial_a.clone();
        let mut b = self.initial_b.clone();
        for (index, &node) in self.endpoint_nodes.iter().enumerate() {
            if !permitted[index] {
                a[node] = false;
            }
        }
        self.system
            .prune(&mut a, &mut b, |layer, before_a, before_b, a, b| {
                if !record_stages {
                    return;
                }
                observe(LivePruneStage {
                    layer,
                    surviving_a: self.system.a.live_ids(a),
                    surviving_b: self.system.b.live_ids(b),
                    removed_a: self
                        .system
                        .a
                        .ids
                        .iter()
                        .enumerate()
                        .filter_map(|(i, &id)| (before_a[i] && !a[i]).then_some(id))
                        .collect(),
                    removed_b: self
                        .system
                        .b
                        .ids
                        .iter()
                        .enumerate()
                        .filter_map(|(i, &id)| (before_b[i] && !b[i]).then_some(id))
                        .collect(),
                });
            })?;
        let anchors = [a[self.anchor_a], b[self.anchor_b]];
        if !a[self.anchor_a] || !b[self.anchor_b] {
            return Ok((Vec::new(), anchors));
        }
        let mut admitted = Vec::with_capacity(eligible.len());
        admitted.extend(
            eligible
                .iter()
                .copied()
                .filter(|&index| a[self.endpoint_nodes[index]]),
        );
        Ok((admitted, anchors))
    }
}

#[cfg(test)]
#[path = "research_topology_live_tests.rs"]
mod tests;
