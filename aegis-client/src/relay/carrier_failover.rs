//! Runtime glue for ordered carrier failover (carrier program D3).
//!
//! One process-wide controller per admitted relay profile orders the explicit
//! endpoint pool for every TCP and UDP session and learns from typed carrier
//! signals. Only the order changes: each attempt keeps its outer verification,
//! inner device authentication, admission and no-replay rules, and when every
//! carrier fails the existing fail-closed terminal applies. There is no
//! native-egress branch here.
mod network;
mod quic_v2;
#[cfg(windows)]
mod windows_memory;
#[cfg(windows)]
use windows_memory::directory as fallback_memory_dir;

use super::EffectiveRelayEndpoint;
use aegis_client::carrier_session::{
    load_memory as load_carrier_memory, network_salt, store_memory as store_carrier_memory,
};
use aegis_core::brain::carrier_failover::{
    CarrierFailover, CarrierFailoverSettings, CarrierOutcome, CarrierPlan, CarrierSignal,
    CarrierTransition,
};
use aegis_core::RelaySettings;
use network::Network;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// Profiles with live controllers. An installed client normally has one; the
/// least recently used profile is evicted beyond this bound. Every test of one
/// process has profiles of its own, and none may evict another's.
const MAX_PROFILES: usize = if cfg!(test) { 4096 } else { 32 };
type Shared = Arc<Mutex<CarrierFailover>>;
/// Profile identity, controller, last use, and the fingerprint of the
/// persistent salt the controller's memory belongs to (`None`: process salt).
type Registry = Vec<([u8; 32], Shared, Instant, Option<[u8; 32]>)>;
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

// The controller accepts std::Instant. In tests retain Tokio's runtime-local
// clock when crossing that boundary, so cooldowns can be advanced explicitly
// without charging scheduler stalls during real loopback I/O.
fn monotonic_now() -> Instant {
    #[cfg(test)]
    {
        tokio::time::Instant::now().into_std()
    }
    #[cfg(not(test))]
    {
        Instant::now()
    }
}

fn profile_identity(settings: &RelaySettings, endpoints: &[EffectiveRelayEndpoint]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"aegis.carrier-failover.profile.v1\0");
    for endpoint in endpoints {
        for part in [&endpoint.server, &endpoint.server_name] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        if endpoint.outer_geneva {
            // A fallback rung is a separate carrier with its own breaker.
            hash.update(b"\0outer-geneva");
        }
    }
    let identity = serde_json::json!({
        "ca": settings.ca_cert,
        "inner": settings.inner_tls.as_ref().map(|inner| (&inner.server_name, &inner.cert)),
        "ech": (&settings.ech_config_list, &settings.ech_config_list_base64),
        "policy": settings.carrier_failover,
    });
    hash.update(identity.to_string().as_bytes());
    if settings.quic_v2.enabled {
        hash.update(b"quic-v2");
        hash.update([settings.quic_v2.initial_timeouts]);
    }
    hash.finalize().into()
}

/// The profile's live controller. A new one loads `memory` when given.
/// `epoch` is the fingerprint of the persistent salt in use: a controller
/// built under another salt (rotated, or replaced by another process) is
/// dropped with its memory, so no record survives rotation in a running
/// client and none is written back.
fn controller(
    identity: [u8; 32],
    policy: &CarrierFailoverSettings,
    carriers: usize,
    memory: Option<&std::path::Path>,
    epoch: Option<[u8; 32]>,
) -> anyhow::Result<Shared> {
    let mut registry = REGISTRY
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .map_err(|_| anyhow::anyhow!("carrier failover registry unavailable"))?;
    let now = monotonic_now();
    if let Some(index) = registry.iter().position(|(key, ..)| *key == identity) {
        let entry = &mut registry[index];
        if epoch.is_none() || entry.3 == epoch {
            entry.2 = now;
            return Ok(entry.1.clone());
        }
        registry.swap_remove(index);
    }
    if registry.len() >= MAX_PROFILES {
        if let Some(oldest) = registry
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, _, used, _))| *used)
            .map(|(index, _)| index)
        {
            registry.swap_remove(oldest);
        }
    }
    let failover = CarrierFailover::new(policy.clone(), carriers).map_err(anyhow::Error::msg)?;
    let shared = Arc::new(Mutex::new(failover));
    if let Some(dir) = memory {
        if let Ok(mut guard) = shared.lock() {
            if load_carrier_memory(dir, &identity, &mut guard, monotonic_now()).is_err() {
                tracing::warn!("carrier memory refused");
            }
        }
    }
    registry.push((identity, shared.clone(), now, epoch));
    Ok(shared)
}

/// The local path changed (address, interface or gateway): lift the rests
/// that dials on the old or a half-built path started, in every profile.
/// Returns how many were lifted.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn path_changed() -> usize {
    let Some(registry) = REGISTRY.get() else {
        return 0;
    };
    let Ok(registry) = registry.lock() else {
        return 0;
    };
    let now = monotonic_now();
    registry
        .iter()
        .filter_map(|(_, shared, ..)| shared.lock().ok())
        .map(|mut controller| {
            controller.path_changed(now, aegis_client::carrier_session::PATH_CHANGE_WINDOW)
        })
        .sum()
}

#[cfg(test)]
use aegis_core::brain::carrier_failover::NetworkKey;
#[cfg(test)]
static TEST_NETWORKS: Mutex<Vec<([u8; 32], NetworkKey)>> = Mutex::new(Vec::new());

/// Test-only: pin the network key observed by one profile.
#[cfg(test)]
pub(super) fn set_test_network(settings: &RelaySettings, key: NetworkKey) {
    // UDP uses the base pool; TCP adds a fallback Geneva rung when selected.
    // Without that rung both lists, and so both identities, are the same.
    let mut networks = TEST_NETWORKS.lock().unwrap();
    for endpoints in [
        super::effective_relay_endpoints(settings),
        super::effective_relay_tcp_endpoints(settings),
    ] {
        let identity = profile_identity(settings, &endpoints);
        networks.retain(|(id, _)| *id != identity);
        networks.push((identity, key));
    }
}

/// Test-only view of the shared controller for one profile.
#[cfg(test)]
pub(super) fn inspect<T>(settings: &RelaySettings, view: impl FnOnce(&CarrierFailover) -> T) -> T {
    // The TCP controller; it equals the UDP one unless a fallback rung exists.
    let endpoints = super::effective_relay_tcp_endpoints(settings);
    let identity = profile_identity(settings, &endpoints);
    let policy = settings.carrier_failover.as_ref().expect("failover policy");
    let memory = memory_dir();
    let choice = salt_choice(policy, memory.as_deref(), SystemTime::now());
    let shared = controller(
        identity,
        policy,
        endpoints.len(),
        choice.memory(memory.as_deref()),
        choice.epoch(),
    )
    .unwrap();
    let guard = shared.lock().unwrap();
    view(&guard)
}

enum SaltChoice {
    /// Setting off, or a test pin: the process salt, and memory may load.
    Process,
    /// The file in the memory directory. Memory may load.
    Persistent([u8; 32]),
    /// The salt file is missing a directory, or it is corrupt or substituted.
    /// Memory is neither loaded nor written. The session still opens, on the
    /// process salt.
    Refused,
}

impl SaltChoice {
    /// The memory directory this choice may read and write.
    fn memory<'a>(&self, dir: Option<&'a std::path::Path>) -> Option<&'a std::path::Path> {
        match self {
            SaltChoice::Refused => None,
            SaltChoice::Process | SaltChoice::Persistent(_) => dir,
        }
    }

    /// Fingerprint of a persistent salt. The salt itself is not kept here.
    fn epoch(&self) -> Option<[u8; 32]> {
        let SaltChoice::Persistent(salt) = self else {
            return None;
        };
        Some(salt_epoch(salt))
    }
}

fn salt_epoch(salt: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"aegis.carrier-failover.salt-epoch.v1\0");
    hash.update(salt);
    hash.finalize().into()
}

/// Salt rotation and memory publication. The write reads the salt and
/// publishes under this lock, which rotation also holds, so a session opened
/// on the previous salt cannot put that memory back after the file moves on.
static SALT_FILE: Mutex<()> = Mutex::new(());

fn salt_choice(
    policy: &CarrierFailoverSettings,
    dir: Option<&std::path::Path>,
    now: SystemTime,
) -> SaltChoice {
    if !policy.persistent_network_salt {
        return SaltChoice::Process;
    }
    let Some(dir) = dir else {
        return SaltChoice::Refused;
    };
    // Sessions open concurrently. One of them creates or rotates the file at
    // a time, so every session in this process derives keys from one salt.
    let _file = SALT_FILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match network_salt(dir, now) {
        Ok(salt) => SaltChoice::Persistent(salt),
        Err(_) => SaltChoice::Refused,
    }
}

fn network_for(identity: &[u8; 32], choice: &SaltChoice) -> Network {
    #[cfg(test)]
    if let Some(network) = network::tests::pinned(identity) {
        return network;
    }
    #[cfg(test)]
    if let Some((_, key)) = TEST_NETWORKS
        .lock()
        .unwrap()
        .iter()
        .find(|(id, _)| id == identity)
    {
        return Network::Known(*key);
    }
    let _ = identity;
    match choice {
        SaltChoice::Persistent(salt) => Network::current(Some(salt)),
        SaltChoice::Process | SaltChoice::Refused => Network::current(None),
    }
}

struct SessionShared {
    quic_v2: quic_v2::Evidence,
    controller: Shared,
    network: Network,
    identity: [u8; 32],
    policy: CarrierFailoverSettings,
    /// Authenticated shaping owns the outer wire schedule; an unshaped
    /// periodic PING record would be visible beside it, so liveness is off.
    liveness_allowed: bool,
    carriers: usize,
    /// Directory of the on-disk memory, resolved once per session.
    memory: Option<std::path::PathBuf>,
    /// Fingerprint of the persistent salt this session may publish under.
    /// `None` is the process salt: there is no generation to retire.
    salt_epoch: Option<[u8; 32]>,
    /// Резерв этой сессии снимается ровно один раз, даже при смене сети.
    pending_trial: Option<(usize, AtomicBool)>,
}

/// One relay session's attempt order. Dropping it releases a reserved
/// recovery trial that was never attempted.
pub(super) struct Session {
    shared: Arc<SessionShared>,
    order: Vec<usize>,
    trial: Option<(usize, Arc<AtomicBool>)>,
}

impl Session {
    /// `None` when the profile has no failover policy (fixed pool order).
    pub(super) fn prepare(
        settings: &RelaySettings,
        endpoints: &[EffectiveRelayEndpoint],
    ) -> anyhow::Result<Option<Self>> {
        Self::prepare_in(settings, endpoints, memory_dir(), SystemTime::now())
    }

    /// Подтверждение политики использует отдельный вид плана.
    pub(super) fn prepare_confirmation(
        settings: &RelaySettings,
        endpoints: &[EffectiveRelayEndpoint],
    ) -> anyhow::Result<Option<Self>> {
        Self::prepare_with(settings, endpoints, memory_dir(), SystemTime::now(), true)
    }

    /// [`Self::prepare`] with the memory directory and wall clock supplied.
    fn prepare_in(
        settings: &RelaySettings,
        endpoints: &[EffectiveRelayEndpoint],
        memory: Option<std::path::PathBuf>,
        wall: SystemTime,
    ) -> anyhow::Result<Option<Self>> {
        Self::prepare_with(settings, endpoints, memory, wall, false)
    }

    fn prepare_with(
        settings: &RelaySettings,
        endpoints: &[EffectiveRelayEndpoint],
        memory: Option<std::path::PathBuf>,
        wall: SystemTime,
        confirmation: bool,
    ) -> anyhow::Result<Option<Self>> {
        let Some(policy) = &settings.carrier_failover else {
            aegis_explain::emit(
                aegis_explain::Module::Carrier,
                aegis_explain::Decision::Skipped,
                aegis_explain::Reason::NotConfigured,
                aegis_explain::Metrics::default(),
            );
            return Ok(None);
        };
        anyhow::ensure!(
            settings.endpoint_bandit.is_none() && settings.inner_tls.is_some(),
            "carrier failover requires device inner TLS and no endpoint bandit"
        );
        let identity = profile_identity(settings, endpoints);
        let choice = salt_choice(policy, memory.as_deref(), wall);
        let shared = controller(
            identity,
            policy,
            endpoints.len(),
            choice.memory(memory.as_deref()),
            choice.epoch(),
        )?;
        let network = network_for(&identity, &choice);
        explain_network(&network, &choice, memory.is_some());
        let plan = match network.planned() {
            Some(key) => {
                let mut controller = shared
                    .lock()
                    .map_err(|_| anyhow::anyhow!("carrier failover state unavailable"))?;
                if confirmation {
                    controller.plan_confirmation(key, monotonic_now())
                } else {
                    controller.plan(key, monotonic_now())
                }
            }
            // No network is known: no memory is read, and none is created.
            None => CarrierPlan {
                order: (0..endpoints.len()).collect(),
                trial: None,
            },
        };
        Ok(Some(Self {
            shared: Arc::new(SessionShared {
                quic_v2: quic_v2::Evidence::new(settings, endpoints),
                controller: shared,
                network,
                identity,
                policy: policy.clone(),
                liveness_allowed: settings.authenticated_shaping.is_none(),
                carriers: endpoints.len(),
                memory: choice
                    .memory(memory.as_deref())
                    .map(std::path::Path::to_path_buf),
                salt_epoch: choice.epoch(),
                pending_trial: plan.trial.map(|index| (index, AtomicBool::new(true))),
            }),
            order: plan.order,
            trial: plan
                .trial
                .map(|carrier| (carrier, Arc::new(AtomicBool::new(false)))),
        }))
    }

    pub(super) fn order(&self) -> &[usize] {
        &self.order
    }

    pub(super) fn ticket(&self, carrier: usize) -> Ticket {
        let trial = self
            .trial
            .as_ref()
            .filter(|(index, _)| *index == carrier)
            .map(|(_, settled)| settled.clone());
        Ticket(Arc::new(TicketInner {
            shared: self.shared.clone(),
            carrier,
            started: monotonic_now(),
            trial,
            state: AtomicU8::new(0),
            degraded: AtomicBool::new(false),
        }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some((carrier, settled)) = &self.trial {
            if !settled.swap(true, Ordering::AcqRel) {
                self.shared
                    .record(*carrier, monotonic_now(), CarrierOutcome::Neutral);
            }
        }
    }
}

impl SessionShared {
    fn record(&self, carrier: usize, started: Instant, outcome: CarrierOutcome) {
        #[cfg(windows)]
        crate::windows_path_events::note_global(format_args!("carrier {carrier} {outcome:?}"));
        let reserved = self.pending_trial.as_ref().is_some_and(|(index, pending)| {
            *index == carrier && pending.swap(false, Ordering::AcqRel)
        });
        let Some(network) = self.network.key() else {
            if let (true, Some(planned), Ok(mut controller)) =
                (reserved, self.network.planned(), self.controller.lock())
            {
                controller.release_trial(planned, carrier);
            }
            return;
        };
        let transitions = match self.controller.lock() {
            Ok(mut controller) => {
                controller.record_attempt(network, carrier, started, outcome, monotonic_now())
            }
            Err(_) => return,
        };
        // Only a breaker change is written: an opened, healthy or neutral
        // session that changes nothing does not touch the disk. Every relay
        // session records at least twice, under the shared controller lock.
        let changed = !transitions.is_empty() || matches!(outcome, CarrierOutcome::Failed(_));
        for transition in transitions {
            super::events::emit_relay_carrier_state_changed(
                &network.label(),
                self.carriers,
                &transition,
            );
        }
        if let (true, Some(dir)) = (changed, &self.memory) {
            self.publish_memory(dir);
        }
    }

    #[cfg(test)]
    fn record_now(&self, carrier: usize, outcome: CarrierOutcome) {
        self.record(carrier, monotonic_now(), outcome);
    }

    fn publish_memory(&self, dir: &std::path::Path) {
        // Take the salt lock before the controller lock. Rotation holds this
        // same lock while it replaces the salt and deletes the records, and
        // it does not lock the controller, so the write cannot sit between
        // those two steps.
        let _salt = self.policy.persistent_network_salt.then(|| {
            SALT_FILE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        if self.policy.persistent_network_salt {
            let Some(epoch) = self.salt_epoch else {
                return;
            };
            let current = aegis_client::carrier_session::stored_network_salt(dir)
                .ok()
                .map(|salt| salt_epoch(&salt));
            if current != Some(epoch) {
                return;
            }
        }
        if let Ok(guard) = self.controller.lock() {
            if store_carrier_memory(dir, &self.identity, &guard, monotonic_now()).is_err() {
                tracing::warn!("carrier memory refused");
            }
        }
    }
}

const PENDING: u8 = 0;
const OPENED: u8 = 1;
const SETTLED: u8 = 2;

struct TicketInner {
    shared: Arc<SessionShared>,
    carrier: usize,
    /// When this attempt began: failures of attempts under way together are
    /// one observation of the carrier (`CarrierFailover::record_attempt`).
    started: Instant,
    trial: Option<Arc<AtomicBool>>,
    state: AtomicU8,
    degraded: AtomicBool,
}

/// One carrier attempt. Exactly one terminal outcome is recorded; an
/// unsettled ticket records `Neutral` on drop.
#[derive(Clone)]
pub(crate) struct Ticket(Arc<TicketInner>);

impl Ticket {
    fn settle_trial(&self) {
        if let Some(settled) = &self.0.trial {
            settled.store(true, Ordering::Release);
        }
    }

    /// Outer carrier and inner authentication succeeded.
    pub(crate) fn opened(&self) {
        if self
            .0
            .state
            .compare_exchange(PENDING, OPENED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.settle_trial();
            self.0.record(CarrierOutcome::Opened);
        }
    }

    /// The attempt failed before an authenticated session existed.
    pub(super) fn failed_before_open(&self, error: &anyhow::Error) {
        let outcome = match super::secure::pre_auth_signal(error) {
            Some(signal) => CarrierOutcome::Failed(signal),
            None => CarrierOutcome::Neutral,
        };
        self.finish_with(outcome);
    }

    /// An open session observed a degradation; it is recorded once.
    pub(crate) fn degraded(&self, signal: CarrierSignal) {
        if !self.0.degraded.swap(true, Ordering::AcqRel) {
            self.0.record(CarrierOutcome::Failed(signal));
        }
    }

    /// A fault of the pooled connection, not of this session alone.
    /// Every session on the connection is marked degraded, so a later clean
    /// close cannot clear the breaker. `record` is true for one session per
    /// connection event; the others only keep that write.
    pub(crate) fn note_shared_liveness(&self, signal: CarrierSignal, record: bool) {
        self.0.degraded.store(true, Ordering::Release);
        if record {
            self.0.record(CarrierOutcome::Failed(signal));
        }
    }

    /// An open session ended. A clean end with response bytes and no
    /// degradation clears post-authentication degradation; a failed outer
    /// carrier connection is a carrier reset.
    pub(crate) fn closed(&self, carrier_failed: bool, response_observed: bool) {
        if carrier_failed {
            self.degraded(CarrierSignal::SessionReset);
        }
        let outcome = if !self.0.degraded.load(Ordering::Acquire) && response_observed {
            CarrierOutcome::Healthy
        } else {
            CarrierOutcome::Neutral
        };
        self.finish_with(outcome);
    }

    fn finish_with(&self, outcome: CarrierOutcome) {
        if self.0.state.swap(SETTLED, Ordering::AcqRel) != SETTLED {
            self.settle_trial();
            self.0.record(outcome);
        }
    }

    pub(crate) fn liveness(&self) -> Option<Liveness> {
        let policy = &self.0.shared.policy;
        (self.0.shared.liveness_allowed && policy.liveness_enabled()).then(|| Liveness {
            interval: Duration::from_millis(policy.liveness_interval_ms),
            timeout: Duration::from_millis(policy.liveness_timeout_ms),
            collapse: Duration::from_millis(policy.collapse_rtt_ms),
        })
    }
}

impl Drop for TicketInner {
    fn drop(&mut self) {
        if self.state.swap(SETTLED, Ordering::AcqRel) != SETTLED {
            if let Some(settled) = &self.trial {
                settled.store(true, Ordering::Release);
            }
            self.record(CarrierOutcome::Neutral);
        }
    }
}

impl TicketInner {
    fn record(&self, outcome: CarrierOutcome) {
        self.shared.record(self.carrier, self.started, outcome);
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Liveness {
    pub(crate) interval: Duration,
    pub(crate) timeout: Duration,
    pub(crate) collapse: Duration,
}

fn memory_dir() -> Option<std::path::PathBuf> {
    if let Some(path) = aegis_client::carrier_session::installed_memory_directory() {
        return Some(path);
    }
    static FALLBACK: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();
    FALLBACK.get_or_init(fallback_memory_dir).clone()
}

#[cfg(not(windows))]
fn fallback_memory_dir() -> Option<std::path::PathBuf> {
    if let Ok(dir) = std::env::var("AEGIS_CARRIER_MEMORY_DIR") {
        if !dir.is_empty() {
            let path = std::path::PathBuf::from(dir);
            if private_dir(&path) {
                return Some(path);
            }
            tracing::warn!("carrier memory refused");
            return None;
        }
    }
    for parent in [
        "/var/lib/aegis-install/auto-client",
        "/var/lib/aegis-install/client",
    ] {
        let parent = std::path::Path::new(parent);
        if parent.is_dir() {
            let path = parent.join("carrier-memory");
            if private_dir(&path) {
                return Some(path);
            }
        }
    }
    None
}

/// Create `path` (0700 on Unix) and accept it only as a real directory, not
/// a link to one.
#[cfg(not(windows))]
fn private_dir(path: &std::path::Path) -> bool {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).is_ok()
        && std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}

pub(super) fn transition_fields(transition: &CarrierTransition) -> serde_json::Value {
    match transition {
        CarrierTransition::CooldownStarted {
            carrier,
            signal,
            cooldown,
        } => serde_json::json!({
            "transition": "cooldown_started",
            "carrier_index": carrier,
            "signal": signal.as_str(),
            "signal_scope": if signal.pre_auth() { "pre_auth" } else { "post_auth" },
            "cooldown_ms": u64::try_from(cooldown.as_millis()).unwrap_or(u64::MAX),
        }),
        CarrierTransition::ActiveSwitched { from, to } => serde_json::json!({
            "transition": "active_switched",
            "from_index": from,
            "carrier_index": to,
        }),
        CarrierTransition::Recovered { carrier } => serde_json::json!({
            "transition": "recovered",
            "carrier_index": carrier,
        }),
    }
}

#[cfg(test)]
mod network_session_tests;

#[cfg(test)]
mod tests;

fn explain_network(network: &Network, choice: &SaltChoice, have_directory: bool) {
    use aegis_explain::{emit, Decision, Metrics, Module, Reason};
    let reason = match network.planned() {
        None => Reason::NetworkUnresolved,
        Some(key) if key == aegis_core::brain::carrier_failover::NetworkKey::UNKNOWN => {
            Reason::NetworkUnknown
        }
        Some(_) => Reason::NetworkKnown,
    };
    emit(
        Module::Memory,
        Decision::Selected,
        reason,
        Metrics::default(),
    );
    if matches!(choice, SaltChoice::Refused) || !have_directory {
        emit(
            Module::Memory,
            Decision::Skipped,
            if matches!(choice, SaltChoice::Refused) {
                Reason::MemoryRefused
            } else {
                Reason::MemoryDisabled
            },
            Metrics::default(),
        );
    }
}
