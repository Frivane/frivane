//! Bounded endpoint learner shared by the CLI relay and the macOS provider.
//!
//! Callers pass an already verified public identity digest. This module never
//! opens certificate paths, never dials, and never records a reward from Drop
//! or cancellation. Export-only final-owner Drop retains abandonment, without
//! updating the estimator. An active [`AttemptTicket`] holds the context, so registry
//! retirement cannot evict it.

use crate::routing_export::RoutingExport;
use aegis_client::relay_endpoint_policy::EndpointId;
use aegis_core::brain::recent_routes::paper_bandit::PaperBandit;
use aegis_core::brain::AttemptEvidence;
use aegis_core::routing_export::{
    Estimate as ExportEstimate, ExportError, Phase, RoutingEvent, Work,
};
use aegis_core::{RelayEndpointBanditSettings, RelaySettings};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

mod explain;

const MAX_TOTAL_CONTEXTS: usize = 64;
const PROFILE_PREFIX: &[u8] = b"aegis.endpoint-paper-bandit.profile.v1\0";
const CONTEXT_PREFIX: &[u8] = b"aegis.endpoint-paper-bandit.context.v1\0";

pub type Contexts = BTreeMap<[u8; 32], Arc<Mutex<ContextState>>>;

#[derive(Default)]
pub struct Registry {
    pub profiles: BTreeMap<[u8; 32], Contexts>,
}

pub struct ContextState {
    export_context: Option<u64>,
    pub estimator: PaperBandit,
    pub blocked: BTreeMap<EndpointId, Instant>,
    pub failed: bool,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

/// Why rank or `begin_attempt` refused. [`SelectionError::Ineligible`] is a
/// skip (cooldown or dependency), not a carrier failure and not a reward.
#[derive(Debug)]
pub enum SelectionError {
    Export(ExportError),
    Ineligible,
    Message(String),
}

impl std::fmt::Display for SelectionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Export(error) => error.fmt(formatter),
            Self::Ineligible => formatter.write_str("endpoint attempt is ineligible"),
            Self::Message(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for SelectionError {}

impl From<ExportError> for SelectionError {
    fn from(error: ExportError) -> Self {
        Self::Export(error)
    }
}

fn failed(message: impl Into<String>) -> SelectionError {
    SelectionError::Message(message.into())
}

/// Context key for one provider session's admission. Distinct from a CLI
/// target context, so the two owners do not share arms.
pub fn provider_ack_context() -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CONTEXT_PREFIX);
    hash.update(b"provider-ack\0");
    hash.finalize().into()
}

/// Public identity from relay settings plus held certificate bytes.
/// Does not open `settings`' certificate paths and does not read a private key.
pub fn held_profile_identity(
    settings: &RelaySettings,
    outer_ca: &[u8],
    inner_ca: &[u8],
    device_cert: &[u8],
) -> Result<[u8; 32], SelectionError> {
    let bytes = serde_json::to_vec(settings)
        .map_err(|_| failed("endpoint bandit profile identity refused"))?;
    if bytes.len() > 65536 {
        return Err(failed(
            "endpoint bandit profile exceeds bounded identity envelope",
        ));
    }
    let mut hash = Sha256::new();
    hash.update(PROFILE_PREFIX);
    hash.update(bytes);
    for pem in [outer_ca, inner_ca, device_cert] {
        hash.update(
            aegis_core::secure_channel::public_certificate_chain_sha256_pem(pem)
                .map_err(|_| failed("endpoint bandit public certificate identity rejected"))?,
        );
    }
    Ok(hash.finalize().into())
}

/// One admitted learner. `rank` and `begin_attempt` share its baseline and
/// its establishment deadline.
pub struct EndpointLearner {
    export: Option<Arc<RoutingExport>>,
    attested_graph: bool,
    pub(crate) state: Arc<Mutex<ContextState>>,
    pool: Vec<EndpointId>,
    config: RelayEndpointBanditSettings,
    baseline_eligible: OnceLock<Vec<EndpointId>>,
    identity: [u8; 32],
    pub(crate) deadline: tokio::time::Instant,
    dependency: Option<
        Result<
            aegis_core::research_topology::PreparedLiveDependency,
            aegis_core::research_topology::ModelError,
        >,
    >,
}

/// One dial attempt. Drop and cancellation do not observe a reward.
/// Clone shares the same observation, so a copied ticket still records once.
#[derive(Clone)]
pub struct AttemptTicket {
    // Shared final-owner guard: checking Arc::strong_count in ticket Drop would
    // race when two clones disappear concurrently. The inner Drop runs once.
    _abandonment: Option<Arc<Abandonment>>,
    export: Option<Arc<RoutingExport>>,
    export_context: u64,
    attempt_id: u64,
    pub(crate) state: Arc<Mutex<ContextState>>,
    arm: EndpointId,
    cooldown: Duration,
    observed: Arc<AtomicBool>,
    application: Arc<AtomicU8>,
    evidence: Arc<AtomicU8>,
    pub(crate) identity: [u8; 32],
    pub(crate) deadline: tokio::time::Instant,
}

struct Abandonment {
    export: Arc<RoutingExport>,
    context: u64,
    attempt: u64,
    endpoint: usize,
    /// Round at ticket admission, not a reward or a completion-round claim.
    round: u64,
    observed: Arc<AtomicBool>,
    application: Arc<AtomicU8>,
}

impl Drop for Abandonment {
    fn drop(&mut self) {
        if self.observed.load(Ordering::Acquire) {
            return;
        }
        let event = RoutingEvent::Abandoned {
            endpoint: self.endpoint,
            attempt: self.attempt,
            round: self.round,
            outbound: self.application.load(Ordering::Acquire) & 1 != 0,
            inbound: self.application.load(Ordering::Acquire) & 2 != 0,
        };
        let _ = self
            .export
            .record(Work::NonStationaryBandits, self.context, &event);
        // Other routing works retain their existing cancellation vocabulary.
        let cancelled = RoutingEvent::Outcome {
            endpoint: self.endpoint,
            attempt: self.attempt,
            round: self.round,
            outbound: self.application.load(Ordering::Acquire) & 1 != 0,
            inbound: self.application.load(Ordering::Acquire) & 2 != 0,
            reward: None,
            evidence: AttemptEvidence::Cancelled as u8,
        };
        for work in [Work::ErrorAndAttackTolerance, Work::CatastrophicCascade] {
            let _ = self.export.record(work, self.context, &cancelled);
        }
    }
}

impl Registry {
    pub fn admit(
        &mut self,
        identity: [u8; 32],
        context: [u8; 32],
        config: &RelayEndpointBanditSettings,
    ) -> Result<Arc<Mutex<ContextState>>, SelectionError> {
        if let Some(existing) = self
            .profiles
            .get(&identity)
            .and_then(|contexts| contexts.get(&context))
        {
            return Ok(existing.clone());
        }
        // No Weak handles exist. A registry-only strong Arc cannot acquire a
        // new external owner while this exclusive registry lock is held.
        let active = |state: &Arc<Mutex<ContextState>>| Arc::strong_count(state) > 1;
        let total_live = self
            .profiles
            .values()
            .flat_map(BTreeMap::values)
            .filter(|state| active(state))
            .count();
        if total_live >= MAX_TOTAL_CONTEXTS {
            return Err(failed("endpoint bandit live context capacity exhausted"));
        }
        let new_profile = !self.profiles.contains_key(&identity);
        if new_profile {
            let live_profiles = self
                .profiles
                .values()
                .filter(|contexts| contexts.values().any(active))
                .count();
            if live_profiles >= config.max_profiles {
                return Err(failed("endpoint bandit live profile capacity exhausted"));
            }
        } else {
            let live = self.profiles[&identity]
                .values()
                .filter(|state| active(state))
                .count();
            if live >= config.max_contexts_per_profile {
                return Err(failed(
                    "endpoint bandit live per-profile context capacity exhausted",
                ));
            }
        }
        let fresh = Arc::new(Mutex::new(ContextState {
            export_context: None,
            estimator: PaperBandit::new(config.algorithm.clone()).map_err(failed)?,
            blocked: BTreeMap::new(),
            failed: false,
        }));
        if new_profile {
            while self.profiles.len() >= config.max_profiles {
                let victim = self
                    .profiles
                    .iter()
                    .find(|(_, contexts)| contexts.values().all(|state| !active(state)))
                    .map(|(id, _)| *id)
                    .ok_or_else(|| failed("endpoint bandit profile retirement unavailable"))?;
                self.profiles.remove(&victim);
            }
        } else {
            let contexts = self.profiles.get_mut(&identity).expect("existing profile");
            while contexts.len() >= config.max_contexts_per_profile {
                let victim = contexts
                    .iter()
                    .find(|(_, state)| !active(state))
                    .map(|(id, _)| *id)
                    .ok_or_else(|| failed("endpoint bandit context retirement unavailable"))?;
                contexts.remove(&victim);
            }
        }
        while self.profiles.values().map(BTreeMap::len).sum::<usize>() >= MAX_TOTAL_CONTEXTS {
            let (profile, victim) = self
                .profiles
                .iter()
                .find_map(|(profile, contexts)| {
                    contexts
                        .iter()
                        .find(|(_, state)| !active(state))
                        .map(|(id, _)| (*profile, *id))
                })
                .ok_or_else(|| failed("endpoint bandit global context retirement unavailable"))?;
            let contexts = self
                .profiles
                .get_mut(&profile)
                .expect("retirement profile exists");
            contexts.remove(&victim);
            if contexts.is_empty() {
                self.profiles.remove(&profile);
            }
        }
        self.profiles
            .entry(identity)
            .or_default()
            .insert(context, fresh.clone());
        Ok(fresh)
    }
}

impl EndpointLearner {
    /// Admit into the process registry. The digest and pool are the caller's
    /// already checked public identity; this does not open certificate paths.
    pub fn admit(
        identity: [u8; 32],
        context: [u8; 32],
        config: &RelayEndpointBanditSettings,
        pool: &[EndpointId],
        pool_len: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Self, SelectionError> {
        if tokio::time::Instant::now() >= deadline {
            return Err(failed(
                "endpoint admission exceeded establishment deadline before public identity",
            ));
        }
        if pool.is_empty() || pool.len() > 16 {
            return Err(failed("endpoint bandit pool is outside its bound"));
        }
        let mut seen = BTreeMap::new();
        for id in pool {
            if seen.insert(*id, ()).is_some() {
                return Err(failed("endpoint bandit pool repeats an endpoint"));
            }
        }
        let mut registry = REGISTRY
            .get_or_init(|| Mutex::new(Registry::default()))
            .lock()
            .map_err(|_| failed("endpoint bandit registry unavailable"))?;
        let state = registry.admit(identity, context, config)?;
        drop(registry);
        Ok(Self::from_admitted(
            state,
            pool.to_vec(),
            config.clone(),
            identity,
            deadline,
            pool_len,
        ))
    }

    pub fn state(&self) -> &Arc<Mutex<ContextState>> {
        &self.state
    }

    pub fn deadline(&self) -> tokio::time::Instant {
        self.deadline
    }

    pub fn set_deadline(&mut self, deadline: tokio::time::Instant) {
        self.deadline = deadline;
    }

    pub fn from_admitted(
        state: Arc<Mutex<ContextState>>,
        pool: Vec<EndpointId>,
        config: RelayEndpointBanditSettings,
        identity: [u8; 32],
        deadline: tokio::time::Instant,
        pool_len: usize,
    ) -> Self {
        let dependency = config
            .dependency_policy
            .as_ref()
            .map(|policy| policy.prepare(pool_len));
        Self {
            export: crate::routing_export::active(),
            attested_graph: false,
            state,
            pool,
            config,
            baseline_eligible: OnceLock::new(),
            identity,
            deadline,
            dependency,
        }
    }

    /// Only a snapshot already checked by the caller can mark graph custody.
    pub fn bind_verified_graph(
        &mut self,
        snapshot: &aegis_core::research_topology::VerifiedTopologySnapshot,
    ) -> Result<(), SelectionError> {
        let policy = self
            .config
            .dependency_policy
            .as_ref()
            .ok_or_else(|| failed("missing graph"))?;
        if aegis_core::research_topology::canonical_graph_digest(policy)
            .map_err(|_| failed("graph digest"))?
            != snapshot.graph
        {
            return Err(failed("verified graph mismatch"));
        }
        self.attested_graph = true;
        Ok(())
    }

    /// Explicit research owner injection, also used by producer-shaped fixtures.
    pub fn with_research_export(mut self, export: Arc<RoutingExport>) -> Self {
        self.export = Some(export);
        self
    }

    fn export_context(&self, state: &mut ContextState) -> Result<u64, SelectionError> {
        let Some(export) = &self.export else {
            return Ok(0);
        };
        export.check()?;
        if let Some(context) = state.export_context {
            return Ok(context);
        }
        let context = export.context();
        let event = RoutingEvent::Context {
            algorithm: self.config.algorithm.clone(),
            pool: self.pool.iter().map(|id| id.0).collect(),
            starting_round: state.estimator.rounds(),
        };
        for work in [
            Work::NonStationaryBandits,
            Work::ErrorAndAttackTolerance,
            Work::CatastrophicCascade,
        ] {
            export.record(work, context, &event)?;
        }
        state.export_context = Some(context);
        Ok(context)
    }

    /// Order `eligible` for this instant. Cooldown uses `now`. The
    /// establishment deadline is the one captured at admit.
    pub fn rank(
        &self,
        eligible: &[EndpointId],
        now: Instant,
    ) -> Result<Vec<EndpointId>, SelectionError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| failed("endpoint bandit state unavailable"))?;
        let export_context = self.export_context(&mut state)?;
        if state.failed {
            return Err(failed("endpoint bandit estimator refused"));
        }
        if tokio::time::Instant::now() >= self.deadline {
            return Err(failed("endpoint ranking establishment deadline exceeded"));
        }
        let mut indices = Vec::with_capacity(eligible.len());
        for id in eligible {
            if !self.pool.contains(id) {
                return Err(failed("endpoint rank received an unadmitted identity"));
            }
            if indices.contains(id) {
                return Err(failed("duplicate endpoint eligibility"));
            }
            indices.push(*id);
        }
        // Only the explicit optional policy builds a graph or remembers eligibility.
        // The first real caller's hard-eligible set may never be expanded later.
        let admitted = if self.config.dependency_policy.is_some() {
            let baseline = self.baseline_eligible.get_or_init(|| indices.clone());
            if baseline != &indices {
                return Err(failed("endpoint eligibility cannot be rebound"));
            }
            Some(self.dependency_admission(&state, baseline, now, Phase::PreRank)?)
        } else {
            None
        };
        let mut ranked = Vec::new();
        for id in &indices {
            if state.blocked.get(id).is_some_and(|until| now < *until) {
                continue;
            }
            if let Some(admitted) = &admitted {
                if !admitted.contains(id) {
                    continue;
                }
            }
            let estimate = state.estimator.estimate(&format!("{:02}", id.0));
            ranked.push((
                *id,
                estimate.effective_trials == 0.0,
                estimate.mean + estimate.bonus,
            ));
        }
        ranked.sort_by(|left, right| {
            right
                .1
                .cmp(&left.1)
                .then_with(|| right.2.total_cmp(&left.2))
        });
        if tokio::time::Instant::now() >= self.deadline {
            return Err(failed(
                "endpoint graph/ranking establishment deadline exceeded",
            ));
        }
        let ranked: Vec<_> = ranked.into_iter().map(|ranked| ranked.0).collect();
        if let Some(export) = &self.export {
            let estimates = ranked
                .iter()
                .map(|id| {
                    let estimate = state.estimator.estimate(&format!("{:02}", id.0));
                    ExportEstimate {
                        endpoint: id.0,
                        effective_trials: estimate.effective_trials,
                        mean: estimate.mean,
                        bonus: estimate.bonus,
                    }
                })
                .collect();
            export.record(
                Work::NonStationaryBandits,
                export_context,
                &RoutingEvent::Rank {
                    round: state.estimator.rounds(),
                    eligible: indices.iter().map(|id| id.0).collect(),
                    cooldown: indices
                        .iter()
                        .filter(|id| state.blocked.get(id).is_some_and(|until| now < *until))
                        .map(|id| id.0)
                        .collect(),
                    dependency_admitted: admitted
                        .as_ref()
                        .map(|ids| ids.iter().map(|id| id.0).collect()),
                    ranked: ranked.iter().map(|id| id.0).collect(),
                    estimates,
                },
            )?;
        }
        explain::ranked(self, &state, &ranked);
        Ok(ranked)
    }

    fn current_dependency_admission(
        &self,
        state: &ContextState,
        baseline: &[EndpointId],
        now: Instant,
    ) -> Result<Vec<EndpointId>, SelectionError> {
        self.dependency_admission(state, baseline, now, Phase::PreAttempt)
    }

    fn dependency_admission(
        &self,
        state: &ContextState,
        baseline: &[EndpointId],
        now: Instant,
        phase: Phase,
    ) -> Result<Vec<EndpointId>, SelectionError> {
        let policy = self
            .dependency
            .as_ref()
            .ok_or_else(|| failed("endpoint dependency policy missing"))?
            .as_ref()
            .map_err(|error| failed(error.to_string()))?;
        let eligible: Vec<_> = baseline
            .iter()
            .copied()
            .filter(|id| !state.blocked.get(id).is_some_and(|until| now < *until))
            .map(|id| id.0)
            .collect();
        let admitted = if let Some(export) = &self.export {
            let trace = policy
                .trace(&eligible)
                .map_err(|error| failed(error.to_string()))?;
            let declared = self
                .config
                .dependency_policy
                .as_ref()
                .ok_or_else(|| failed("missing graph"))?;
            let graph = aegis_core::research_topology::canonical_graph_digest(declared)
                .map_err(|_| failed("graph digest"))?;
            let event = RoutingEvent::Connectivity {
                phase,
                graph_sha256: hex::encode(graph.0),
                attested: self.attested_graph,
                eligible: eligible.clone(),
                admitted: trace.admitted.clone(),
                anchors: trace.anchors,
                stages: trace.stages,
            };
            for work in [Work::ErrorAndAttackTolerance, Work::CatastrophicCascade] {
                export.record(
                    work,
                    state.export_context.ok_or(ExportError::State)?,
                    &event,
                )?;
            }
            trace.admitted
        } else {
            policy
                .admit(&eligible)
                .map_err(|error| failed(error.to_string()))?
        };
        if tokio::time::Instant::now() >= self.deadline {
            return Err(failed(
                "endpoint dependency admission establishment deadline exceeded",
            ));
        }
        Ok(admitted.into_iter().map(EndpointId).collect())
    }

    /// Start one attempt. [`SelectionError::Ineligible`] means the arm is in
    /// cooldown or outside the dependency admission: the caller skips it and
    /// records nothing.
    pub fn begin_attempt(
        &self,
        id: EndpointId,
        deadline: tokio::time::Instant,
    ) -> Result<AttemptTicket, SelectionError> {
        if !self.pool.contains(&id) {
            return Err(failed("endpoint was not admitted by pinned pool"));
        }
        let ticket_deadline = deadline.min(self.deadline);
        let mut state = self
            .state
            .lock()
            .map_err(|_| failed("endpoint bandit state unavailable"))?;
        let export_context = self.export_context(&mut state)?;
        if state.failed {
            return Err(failed("endpoint bandit estimator refused"));
        }
        if state
            .blocked
            .get(&id)
            .is_some_and(|until| Instant::now() < *until)
        {
            return Err(SelectionError::Ineligible);
        }
        if self.config.dependency_policy.is_some() {
            let baseline = self
                .baseline_eligible
                .get()
                .ok_or_else(|| failed("endpoint dependency attempt requires ranked eligibility"))?;
            if !self
                .current_dependency_admission(&state, baseline, Instant::now())?
                .contains(&id)
            {
                return Err(SelectionError::Ineligible);
            }
        }
        if tokio::time::Instant::now() >= ticket_deadline {
            return Err(failed("endpoint attempt establishment deadline exceeded"));
        }
        let attempt_id = self.export.as_ref().map_or(0, |export| export.attempt());
        if let Some(export) = &self.export {
            for work in [
                Work::NonStationaryBandits,
                Work::ErrorAndAttackTolerance,
                Work::CatastrophicCascade,
            ] {
                export.record(
                    work,
                    export_context,
                    &RoutingEvent::Attempt {
                        endpoint: id.0,
                        attempt: attempt_id,
                    },
                )?;
            }
        }
        let observed = Arc::new(AtomicBool::new(false));
        let application = Arc::new(AtomicU8::new(0));
        let abandonment = self.export.as_ref().map(|export| {
            Arc::new(Abandonment {
                export: export.clone(),
                context: export_context,
                attempt: attempt_id,
                endpoint: id.0,
                round: state.estimator.rounds(),
                observed: observed.clone(),
                application: application.clone(),
            })
        });
        Ok(AttemptTicket {
            _abandonment: abandonment,
            export: self.export.clone(),
            export_context,
            attempt_id,
            state: self.state.clone(),
            arm: id,
            cooldown: Duration::from_millis(self.config.pre_auth_block_ms),
            observed,
            application,
            evidence: Arc::new(AtomicU8::new(0)),
            identity: self.identity,
            deadline: ticket_deadline,
        })
    }
}

impl AttemptTicket {
    pub fn establishment_boundary(
        &self,
        boundary: aegis_core::routing_export::EstablishmentBoundary,
    ) -> Result<(), ExportError> {
        let Some(export) = &self.export else {
            return Ok(());
        };
        let remaining_ns = u64::try_from(
            self.deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_nanos(),
        )
        .map_err(|_| ExportError::State)?;
        export.record(
            Work::NonStationaryBandits,
            self.export_context,
            &RoutingEvent::Establishment {
                endpoint: self.arm.0,
                attempt: self.attempt_id,
                boundary,
                remaining_ns,
            },
        )
    }

    /// Export-only numeric identity for the actual socket boundary. Neither
    /// this ticket nor a successful local connect attests an independent peer.
    pub(crate) fn export_binding(&self) -> Option<(Arc<RoutingExport>, u64, usize, u64)> {
        self.export.as_ref().map(|export| {
            (
                export.clone(),
                self.export_context,
                self.arm.0,
                self.attempt_id,
            )
        })
    }

    pub fn state(&self) -> &Arc<Mutex<ContextState>> {
        &self.state
    }

    pub fn set_deadline(&mut self, deadline: tokio::time::Instant) {
        self.deadline = deadline;
    }

    pub fn deadline(&self) -> tokio::time::Instant {
        self.deadline
    }

    pub fn identity(&self) -> [u8; 32] {
        self.identity
    }

    /// Authenticated refusal. Records one zero reward and does not start a
    /// cooldown, so a later session does not treat it as a carrier outage.
    pub fn terminal_failure(&self) {
        self.observe(AttemptEvidence::TerminalFailure);
    }

    /// Exactly one outcome. Positive evidence means authenticated application
    /// bytes accepted outbound AND response observed, never TLS/Open/ACK alone.
    pub fn accepted_sent(&self) {
        self.application_evidence(1);
    }

    pub fn observed_response(&self) {
        self.application_evidence(2);
    }

    fn application_evidence(&self, flag: u8) {
        if self.application.fetch_or(flag, Ordering::AcqRel) | flag == 3 {
            self.progress();
        }
    }

    pub fn progress(&self) {
        self.observe(AttemptEvidence::ProgressObserved);
    }

    pub fn pre_auth_failure(&self) {
        self.observe(AttemptEvidence::PreAuthOutage);
    }

    /// Evidence is retained even after reward settlement. In particular a reset
    /// after progress is terminal evidence, not a second trial. Identity/ECH/
    /// certificate refusals keep the existing zero reward if they settle first,
    /// but never create an outage cooldown or authorize carrier fallback.
    /// Explicit cancellation closes an unobserved attempt without a trial;
    /// Final-owner Drop exports abandonment only; it never observes a reward.
    pub fn observe(&self, evidence: AttemptEvidence) {
        self.evidence.fetch_or(evidence as u8, Ordering::AcqRel);
        if self.observed.swap(true, Ordering::AcqRel) {
            if let Some(export) = &self.export {
                let event = RoutingEvent::Evidence {
                    endpoint: self.arm.0,
                    attempt: self.attempt_id,
                    evidence: evidence as u8,
                };
                for work in [
                    Work::NonStationaryBandits,
                    Work::ErrorAndAttackTolerance,
                    Work::CatastrophicCascade,
                ] {
                    let _ = export.record(work, self.export_context, &event);
                }
            }
            return;
        }
        let Some(reward) = evidence.reward() else {
            if let Some(export) = &self.export {
                let Ok(state) = self.state.lock() else {
                    export.fail(ExportError::State);
                    return;
                };
                let round = state.estimator.rounds();
                let event = RoutingEvent::Outcome {
                    endpoint: self.arm.0,
                    attempt: self.attempt_id,
                    round,
                    outbound: self.application.load(Ordering::Acquire) & 1 != 0,
                    inbound: self.application.load(Ordering::Acquire) & 2 != 0,
                    reward: None,
                    evidence: evidence as u8,
                };
                for work in [
                    Work::NonStationaryBandits,
                    Work::ErrorAndAttackTolerance,
                    Work::CatastrophicCascade,
                ] {
                    let _ = export.record(work, self.export_context, &event);
                }
                drop(state);
            }
            return;
        };
        let Ok(mut state) = self.state.lock() else {
            if let Some(export) = &self.export {
                export.fail(ExportError::State);
            }
            return;
        };
        if state
            .estimator
            .observe(&format!("{:02}", self.arm.0), reward)
            .is_err()
        {
            state.failed = true;
            if let Some(export) = &self.export {
                export.fail(ExportError::State);
            }
            return;
        }
        if evidence == AttemptEvidence::PreAuthOutage {
            if let Some(until) = Instant::now().checked_add(self.cooldown) {
                state.blocked.insert(self.arm, until);
            } else {
                state.failed = true;
            }
        }
        if let Some(export) = &self.export {
            let event = RoutingEvent::Outcome {
                endpoint: self.arm.0,
                attempt: self.attempt_id,
                round: state.estimator.rounds(),
                outbound: self.application.load(Ordering::Acquire) & 1 != 0,
                inbound: self.application.load(Ordering::Acquire) & 2 != 0,
                reward: Some(reward as u8),
                evidence: evidence as u8,
            };
            for work in [
                Work::NonStationaryBandits,
                Work::ErrorAndAttackTolerance,
                Work::CatastrophicCascade,
            ] {
                if export.record(work, self.export_context, &event).is_err() {
                    state.failed = true;
                }
            }
        }
    }

    pub fn has_evidence(&self, evidence: AttemptEvidence) -> bool {
        self.evidence.load(Ordering::Acquire) & evidence as u8 != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::brain::recent_routes::paper_bandit::PaperAlgorithm;
    use aegis_core::brain::AttemptEvidence;

    fn config() -> RelayEndpointBanditSettings {
        RelayEndpointBanditSettings {
            algorithm: PaperAlgorithm::SlidingWindow {
                rounds: 16,
                xi: 1.0,
            },
            max_profiles: 4,
            max_contexts_per_profile: 4,
            pre_auth_block_ms: 1_000,
            dependency_policy: None,
            topology_snapshot: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn research_export_preserves_real_learner_decisions_and_qualified_outcomes() {
        use aegis_core::routing_export::{ExportConfig, Record};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("observed.jsonl");
        let sink = Arc::new(
            RoutingExport::open(&ExportConfig {
                path: path.clone(),
                max_bytes: 1_048_576,
                works: vec![Work::NonStationaryBandits],
            })
            .unwrap(),
        );
        let policy = config();
        let make = || {
            let state = Registry::default()
                .admit([1; 32], [2; 32], &policy)
                .unwrap();
            EndpointLearner::from_admitted(
                state,
                vec![EndpointId(1), EndpointId(0)],
                policy.clone(),
                [1; 32],
                tokio::time::Instant::now() + Duration::from_secs(30),
                2,
            )
        };
        let plain = make();
        let observed = make().with_research_export(sink);
        let now = Instant::now();
        for round in 0..64 {
            let expected = plain.rank(&[EndpointId(1), EndpointId(0)], now).unwrap();
            assert_eq!(
                observed.rank(&[EndpointId(1), EndpointId(0)], now).unwrap(),
                expected
            );
            for learner in [&plain, &observed] {
                let ticket = learner
                    .begin_attempt(expected[0], learner.deadline())
                    .unwrap();
                match round % 4 {
                    0 => {
                        ticket.accepted_sent();
                        ticket.observed_response();
                        ticket.clone().observed_response();
                        ticket.terminal_failure();
                    }
                    1 => {
                        ticket.accepted_sent();
                        ticket.observe(AttemptEvidence::Cancelled);
                    }
                    2 => ticket.terminal_failure(),
                    _ => {
                        ticket.observed_response();
                        ticket.accepted_sent();
                    }
                }
            }
        }
        let bytes = std::fs::read(&path).unwrap();
        let records: Vec<Record> = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let rewards: Vec<_> = records
            .iter()
            .filter_map(|record| match record.observation {
                RoutingEvent::Outcome {
                    reward,
                    outbound,
                    inbound,
                    ..
                } => {
                    if reward == Some(1) {
                        assert!(outbound && inbound);
                    }
                    Some(reward)
                }
                _ => None,
            })
            .collect();
        assert_eq!(rewards.len(), 64);
        assert_eq!(
            rewards.iter().filter(|reward| **reward == Some(1)).count(),
            32
        );
        assert_eq!(rewards.iter().filter(|reward| reward.is_none()).count(), 16);
        assert_eq!(
            plain.state.lock().unwrap().estimator.rounds(),
            observed.state.lock().unwrap().estimator.rounds()
        );
        // This is decision/outcome equivalence on the real learner, not a
        // claimed TLS packet capture or a fixed-entropy wire equivalence proof.
    }

    fn ticket() -> AttemptTicket {
        let policy = config();
        let state = Registry::default()
            .admit([1; 32], [2; 32], &policy)
            .unwrap();
        EndpointLearner::from_admitted(
            state,
            vec![EndpointId(0), EndpointId(1)],
            policy,
            [1; 32],
            tokio::time::Instant::now() + Duration::from_secs(30),
            2,
        )
        .begin_attempt(
            EndpointId(0),
            tokio::time::Instant::now() + Duration::from_secs(30),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn abandoned_export_closes_only_last_clone_without_reward() {
        use aegis_core::routing_export::{ExportConfig, Record};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("abandoned.jsonl");
        let export = Arc::new(
            RoutingExport::open(&ExportConfig {
                path: path.clone(),
                max_bytes: 65536,
                works: vec![Work::NonStationaryBandits],
            })
            .unwrap(),
        );
        let policy = config();
        let state = Registry::default()
            .admit([1; 32], [2; 32], &policy)
            .unwrap();
        let learner = EndpointLearner::from_admitted(
            state,
            vec![EndpointId(0)],
            policy,
            [1; 32],
            tokio::time::Instant::now() + Duration::from_secs(30),
            1,
        )
        .with_research_export(export);
        learner.rank(&[EndpointId(0)], Instant::now()).unwrap();
        let ticket = learner
            .begin_attempt(EndpointId(0), learner.deadline())
            .unwrap();
        ticket.accepted_sent();
        let clone = ticket.clone();
        drop(ticket);
        let read = || -> Vec<Record> {
            std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        };
        assert!(!read()
            .iter()
            .any(|r| serde_json::to_value(&r.observation).unwrap()["event"] == "abandoned"));
        drop(clone);
        let records = read();
        let abandoned: Vec<_> = records
            .iter()
            .filter(|r| serde_json::to_value(&r.observation).unwrap()["event"] == "abandoned")
            .collect();
        assert_eq!(abandoned.len(), 1);
        let event = serde_json::to_value(&abandoned[0].observation).unwrap();
        assert_eq!(event["outbound"], true);
        assert_eq!(event["inbound"], false);
        assert_eq!(event["round"], 0);
        assert_eq!(learner.state.lock().unwrap().estimator.rounds(), 0);
    }

    #[test]
    fn typed_outcome_both_progress_orders_keep_one_trial_and_later_terminal_evidence() {
        for inbound_first in [false, true] {
            let ticket = ticket();
            let clone = ticket.clone();
            if inbound_first {
                ticket.observed_response();
            } else {
                ticket.accepted_sent();
            }
            assert_eq!(
                ticket.state.lock().unwrap().estimator.estimate("00").trials,
                0
            );
            if inbound_first {
                clone.accepted_sent();
            } else {
                clone.observed_response();
            }
            ticket.terminal_failure();
            clone.progress();
            let state = ticket.state.lock().unwrap();
            let estimate = state.estimator.estimate("00");
            assert_eq!((estimate.trials, estimate.mean), (1, 1.0));
            assert!(state.blocked.is_empty());
            assert!(ticket.has_evidence(AttemptEvidence::ProgressObserved));
            assert!(ticket.has_evidence(AttemptEvidence::TerminalFailure));
        }
    }

    #[test]
    fn typed_outcome_cancel_idle_outage_and_identity_refusal_are_distinct() {
        let idle = ticket();
        idle.accepted_sent();
        idle.observe(AttemptEvidence::Cancelled);
        idle.observed_response(); // late notification from another clone
        assert_eq!(
            idle.state.lock().unwrap().estimator.estimate("00").trials,
            0
        );
        assert!(!idle.has_evidence(AttemptEvidence::TerminalFailure));
        let refusal = ticket();
        refusal.terminal_failure();
        refusal.progress();
        let state = refusal.state.lock().unwrap();
        assert_eq!(
            (
                state.estimator.estimate("00").trials,
                state.estimator.estimate("00").mean
            ),
            (1, 0.0)
        );
        assert!(state.blocked.is_empty());
        drop(state);
        let outage = ticket();
        outage.pre_auth_failure();
        outage.pre_auth_failure();
        let state = outage.state.lock().unwrap();
        assert_eq!(state.estimator.estimate("00").trials, 1);
        assert!(state.blocked.contains_key(&EndpointId(0)));
        assert!(outage.has_evidence(AttemptEvidence::PreAuthOutage));
    }

    #[test]
    fn typed_outcome_concurrent_direction_notifications_still_observe_once() {
        let ticket = ticket();
        std::thread::scope(|scope| {
            let barrier = Arc::new(std::sync::Barrier::new(2));
            for outbound in [false, true] {
                let clone = ticket.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..100 {
                        if outbound {
                            clone.accepted_sent();
                        } else {
                            clone.observed_response();
                        }
                    }
                });
            }
        });
        let state = ticket.state.lock().unwrap();
        assert_eq!(
            (
                state.estimator.estimate("00").trials,
                state.estimator.estimate("00").mean
            ),
            (1, 1.0)
        );
    }

    #[test]
    fn dropped_ticket_records_no_reward_and_a_live_ticket_cannot_be_retired() {
        let mut registry = Registry::default();
        let mut policy = config();
        // One slot: a live ticket cannot be retired to admit another context.
        policy.max_profiles = 1;
        policy.max_contexts_per_profile = 1;
        let state = registry.admit([9; 32], [1; 32], &policy).unwrap();
        let learner = EndpointLearner::from_admitted(
            state,
            vec![EndpointId(0), EndpointId(1)],
            policy.clone(),
            [9; 32],
            tokio::time::Instant::now() + Duration::from_secs(3),
            2,
        );
        let now = Instant::now();
        assert_eq!(
            learner.rank(&[EndpointId(0), EndpointId(1)], now).unwrap(),
            vec![EndpointId(0), EndpointId(1)]
        );
        let ticket = learner
            .begin_attempt(
                EndpointId(0),
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        drop(ticket);
        assert_eq!(
            learner
                .state
                .lock()
                .unwrap()
                .estimator
                .estimate("00")
                .trials,
            0
        );
        let held = learner
            .begin_attempt(
                EndpointId(1),
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        drop(learner);
        assert!(registry.admit([9; 32], [2; 32], &policy).is_err());
        drop(held);
        assert!(registry.admit([9; 32], [2; 32], &policy).is_ok());
    }

    #[test]
    fn prepared_graph_rank_and_each_retry_measurement() {
        use aegis_core::research_topology::{GraphInput, LiveDependencyPolicy};
        let graph = GraphInput {
            nodes: (0..32).collect(),
            edges: (0..32)
                .flat_map(|a| (1..=4).map(move |d| [a, (a + d) % 32]))
                .collect(),
        };
        let mut policy = config();
        policy.dependency_policy = Some(LiveDependencyPolicy {
            a: graph.clone(),
            b: graph,
            dependency_pairs: (0..32).map(|i| [i, i]).collect(),
            endpoint_nodes: (0..16).collect(),
            anchor_a: 31,
            anchor_b: 31,
            unavailable_a: vec![],
            unavailable_b: vec![],
        });
        let mut registry = Registry::default();
        let state = registry.admit([7; 32], [8; 32], &policy).unwrap();
        let pool: Vec<_> = (0..16).map(EndpointId).collect();
        let learner = EndpointLearner::from_admitted(
            state,
            pool.clone(),
            policy,
            [7; 32],
            tokio::time::Instant::now() + Duration::from_secs(30),
            16,
        );
        let start = Instant::now();
        let ranked = learner.rank(&pool, Instant::now()).unwrap();
        eprintln!("32-node/128-edge rank incl. mutex: {:?}", start.elapsed());
        assert_eq!(ranked, pool);
        for id in ranked {
            let start = Instant::now();
            let ticket = learner.begin_attempt(id, learner.deadline()).unwrap();
            eprintln!("retry {} incl. mutex: {:?}", id.0, start.elapsed());
            ticket.pre_auth_failure();
        }
        let state = learner.state.lock().unwrap();
        let start = Instant::now();
        assert!(learner
            .current_dependency_admission(&state, &pool, Instant::now())
            .unwrap()
            .is_empty());
        eprintln!(
            "all-excluded admission while mutex held: {:?}",
            start.elapsed()
        );
    }
}
