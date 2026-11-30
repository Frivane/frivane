//! Runtime glue for ordered carrier failover (carrier program D3).
//!
//! One process-wide controller per admitted relay profile orders the explicit
//! endpoint pool for every TCP and UDP session and learns from typed carrier
//! signals. Only the order changes: each attempt keeps its outer verification,
//! inner device authentication, admission and no-replay rules, and when every
//! carrier fails the existing fail-closed terminal applies. There is no
//! native-egress branch here.
mod network;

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
    }
    let identity = serde_json::json!({
        "ca": settings.ca_cert,
        "inner": settings.inner_tls.as_ref().map(|inner| (&inner.server_name, &inner.cert)),
        "ech": (&settings.ech_config_list, &settings.ech_config_list_base64),
        "policy": settings.carrier_failover,
    });
    hash.update(identity.to_string().as_bytes());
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

#[cfg(test)]
use aegis_core::brain::carrier_failover::NetworkKey;
#[cfg(test)]
static TEST_NETWORKS: Mutex<Vec<([u8; 32], NetworkKey)>> = Mutex::new(Vec::new());

/// Test-only: pin the network key observed by one profile.
#[cfg(test)]
pub(super) fn set_test_network(settings: &RelaySettings, key: NetworkKey) {
    let endpoints = super::effective_relay_endpoints(settings);
    let identity = profile_identity(settings, &endpoints);
    let mut networks = TEST_NETWORKS.lock().unwrap();
    networks.retain(|(id, _)| *id != identity);
    networks.push((identity, key));
}

/// Test-only view of the shared controller for one profile.
#[cfg(test)]
pub(super) fn inspect<T>(settings: &RelaySettings, view: impl FnOnce(&CarrierFailover) -> T) -> T {
    let endpoints = super::effective_relay_endpoints(settings);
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

    /// [`Self::prepare`] with the memory directory and wall clock supplied.
    fn prepare_in(
        settings: &RelaySettings,
        endpoints: &[EffectiveRelayEndpoint],
        memory: Option<std::path::PathBuf>,
        wall: SystemTime,
    ) -> anyhow::Result<Option<Self>> {
        let Some(policy) = &settings.carrier_failover else {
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
        let plan = match network.planned() {
            Some(key) => shared
                .lock()
                .map_err(|_| anyhow::anyhow!("carrier failover state unavailable"))?
                .plan(key, monotonic_now()),
            // No network is known: no memory is read, and none is created.
            None => CarrierPlan {
                order: (0..endpoints.len()).collect(),
                trial: None,
            },
        };
        Ok(Some(Self {
            shared: Arc::new(SessionShared {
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
        let Some(network) = self.network.key() else {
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
mod tests {
    use super::*;
    use aegis_client::carrier_session::memory_file;

    pub(super) fn pool(shaping: bool) -> RelaySettings {
        let endpoint = |server: &str, name: &str| aegis_core::RelayEndpointSettings {
            server: server.into(),
            server_name: name.into(),
            masque_server: None,
            masque_server_name: None,
        };
        RelaySettings {
            server: "192.0.2.10:443".into(),
            server_name: "relay.test".into(),
            endpoints: vec![
                endpoint("192.0.2.10:443", "relay.test"),
                endpoint("198.51.100.20:443", "edge.test"),
            ],
            inner_tls: Some(aegis_core::secure_channel::ClientSettings {
                server_name: "inner.test".into(),
                server_ca: "/nonexistent/inner-ca.pem".into(),
                cert: format!("/nonexistent/{shaping}/device.pem").into(),
                key: "/nonexistent/device.key".into(),
            }),
            carrier_failover: Some(CarrierFailoverSettings::default()),
            authenticated_shaping: shaping.then_some(
                aegis_core::carrier_runtime::PrivacySettings {
                    payload_bytes: 1024,
                    cadence_ms: 10,
                    buffer_bytes: 4096,
                    max_wire_bytes: 8_388_608,
                    io_timeout_ms: 1000,
                    session_timeout_ms: 10_000,
                    max_queue_delay_ms: 10_000,
                    poisson_pacing: None,
                    net_shaper: None,
                    adaptive_channel: None,
                    arrival_envelope: None,
                    cover_stream: None,
                    bit_traps: None,
                    liu_channel: None,
                },
            ),
            ..RelaySettings::default()
        }
    }

    #[test]
    fn liveness_probe_is_off_for_authenticated_shaping_profiles() {
        for shaping in [false, true] {
            let settings = pool(shaping);
            let endpoints = super::super::effective_relay_endpoints(&settings);
            let session = Session::prepare(&settings, &endpoints).unwrap().unwrap();
            assert_eq!(session.order(), &[0, 1]);
            assert_eq!(session.ticket(0).liveness().is_some(), !shaping);
        }
        let mut absent = pool(false);
        absent.carrier_failover = None;
        let endpoints = super::super::effective_relay_endpoints(&absent);
        assert!(Session::prepare(&absent, &endpoints).unwrap().is_none());
    }

    #[test]
    fn transition_fields_name_the_index_and_omit_addresses() {
        let fields = transition_fields(&CarrierTransition::CooldownStarted {
            carrier: 0,
            signal: CarrierSignal::HandshakeReset,
            cooldown: Duration::from_millis(5_000),
        });
        let text = fields.to_string();
        assert_eq!(fields["carrier_index"], 0);
        assert_eq!(fields["signal_scope"], "pre_auth");
        assert_eq!(fields["cooldown_ms"], 5_000);
        assert!(!text.contains("192.0.2.1"));
        assert!(fields.get("carrier_server").is_none());
        let fields = transition_fields(&CarrierTransition::ActiveSwitched {
            from: Some(0),
            to: 1,
        });
        assert!(fields.get("from_server").is_none());
        assert!(fields.get("carrier_server").is_none());
        assert_eq!(fields["carrier_index"], 1);
    }

    #[test]
    fn stored_memory_reloads_the_block_and_the_file_has_no_address() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-carrier-memory-{}-{}",
            std::process::id(),
            u128::from(rand::random::<u64>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let identity = [4u8; 32];
        let policy = CarrierFailoverSettings {
            base_cooldown_ms: 5_000,
            ..Default::default()
        };
        let mut brain = CarrierFailover::new(policy.clone(), 2).unwrap();
        let now = Instant::now();
        let network = NetworkKey::derive(&[8; 32], &[b"198.51.100.9:443"]);
        brain.record(
            network,
            0,
            CarrierOutcome::Failed(CarrierSignal::EdgeRefused),
            now,
        );
        store_carrier_memory(&dir, &identity, &brain, now).unwrap();
        let text = std::fs::read_to_string(memory_file(&dir, &identity)).unwrap();
        assert!(!text.contains("198.51.100"));
        assert!(!text.contains("server"));
        let mut restored = CarrierFailover::new(policy, 2).unwrap();
        load_carrier_memory(&dir, &identity, &mut restored, now).unwrap();
        assert_eq!(restored.plan(network, now).order, vec![1, 0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn memory_test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aegis-carrier-memory-{tag}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn blocked_first_carrier(now: Instant) -> CarrierFailover {
        let mut brain = CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();
        brain.record(
            NetworkKey::UNKNOWN,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialRefused),
            now,
        );
        brain
    }

    #[cfg(unix)]
    #[test]
    fn memory_store_never_writes_through_a_planted_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = memory_test_dir("store-link");
        let outside = memory_test_dir("store-link-outside");
        let identity = [5u8; 32];
        let target = memory_file(&dir, &identity);
        let victims = [
            outside.join("victim-temporary"),
            outside.join("victim-final"),
        ];
        for victim in &victims {
            std::fs::write(victim, b"keep").unwrap();
        }
        std::os::unix::fs::symlink(&victims[0], target.with_extension("json.tmp")).unwrap();
        std::os::unix::fs::symlink(&victims[1], &target).unwrap();
        let now = Instant::now();
        let _ = store_carrier_memory(&dir, &identity, &blocked_first_carrier(now), now);
        for victim in &victims {
            assert_eq!(std::fs::read(victim).unwrap(), b"keep", "{victim:?}");
        }
        let meta = std::fs::symlink_metadata(&target).unwrap();
        assert!(
            meta.file_type().is_file(),
            "the memory file is a regular file"
        );
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn memory_load_refuses_and_resets_a_link_a_fifo_an_oversized_or_corrupt_file() {
        use std::os::unix::ffi::OsStrExt;
        let dir = memory_test_dir("load");
        let outside = memory_test_dir("load-outside");
        let identity = [6u8; 32];
        let path = memory_file(&dir, &identity);
        let now = Instant::now();
        let fresh = || CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();

        // A valid memory file elsewhere, linked into the directory.
        store_carrier_memory(&outside, &identity, &blocked_first_carrier(now), now).unwrap();
        let elsewhere = memory_file(&outside, &identity);
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let mut brain = fresh();
        assert!(load_carrier_memory(&dir, &identity, &mut brain, now).is_err());
        assert_eq!(brain.plan(NetworkKey::UNKNOWN, now).order, vec![0, 1]);
        assert!(
            std::fs::symlink_metadata(&path).is_err(),
            "the link is reset"
        );
        assert!(elsewhere.exists(), "the link target is untouched");

        for bad in [
            vec![b' '; aegis_core::brain::carrier_failover::MAX_MEMORY_BYTES + 1],
            b"{not json".to_vec(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            let mut brain = fresh();
            assert!(load_carrier_memory(&dir, &identity, &mut brain, now).is_err());
            assert_eq!(brain.plan(NetworkKey::UNKNOWN, now).order, vec![0, 1]);
            assert!(!path.exists(), "a refused file is reset");
        }

        // A FIFO neither blocks the loader nor loads.
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path; mkfifo only creates a node.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (sender, receiver) = std::sync::mpsc::channel();
        let fifo_dir = dir.clone();
        std::thread::spawn(move || {
            let mut brain = CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();
            let refused =
                load_carrier_memory(&fifo_dir, &identity, &mut brain, Instant::now()).is_err();
            let _ = sender.send(refused);
        });
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok(true));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn memory_trim_removes_only_memory_files() {
        // The macOS extension supplies its own container. Other JSON files
        // there are not carrier memory and are never removed.
        let dir = memory_test_dir("trim");
        for index in 0..40 {
            std::fs::write(dir.join(format!("settings-{index}.json")), b"{}").unwrap();
        }
        let now = Instant::now();
        for index in 0..40u8 {
            store_carrier_memory(&dir, &[index; 32], &blocked_first_carrier(now), now).unwrap();
        }
        for index in 0..40 {
            assert!(
                dir.join(format!("settings-{index}.json")).exists(),
                "{index}"
            );
        }
        let memory = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|entry| !entry.file_name().to_string_lossy().starts_with("settings-"))
            .count();
        assert!(memory <= 32, "{memory} memory files kept");
        assert!(memory_file(&dir, &[39; 32]).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_breaker_change_writes_the_memory_file() {
        let dir = memory_test_dir("writes");
        let identity = [7u8; 32];
        let path = memory_file(&dir, &identity);
        let shared = SessionShared {
            controller: Arc::new(Mutex::new(
                CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap(),
            )),
            network: Network::Known(NetworkKey::UNKNOWN),
            identity,
            policy: CarrierFailoverSettings::default(),
            liveness_allowed: true,
            carriers: 2,
            memory: Some(dir.clone()),
            salt_epoch: None,
        };
        shared.record_now(0, CarrierOutcome::Opened);
        assert!(path.exists(), "a new active carrier is written");
        std::fs::remove_file(&path).unwrap();
        for unchanged in [
            CarrierOutcome::Opened,
            CarrierOutcome::Healthy,
            CarrierOutcome::Neutral,
        ] {
            shared.record_now(0, unchanged);
            assert!(!path.exists(), "{unchanged:?} changed nothing");
        }
        shared.record_now(1, CarrierOutcome::Failed(CarrierSignal::HandshakeReset));
        assert!(path.exists(), "a block is written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn salted_pool(tag: &str) -> RelaySettings {
        let mut settings = pool(false);
        settings.server_name = format!("relay-{tag}-{:016x}.test", rand::random::<u64>());
        settings.endpoints[0].server_name = settings.server_name.clone();
        settings.carrier_failover = Some(CarrierFailoverSettings {
            persistent_network_salt: true,
            ..CarrierFailoverSettings::default()
        });
        settings
    }

    /// A refused salt file disables the memory both ways: nothing is loaded
    /// and a breaker change is not written to the memory directory.
    #[cfg(unix)]
    #[test]
    fn a_refused_salt_writes_no_memory_file() {
        let dir = memory_test_dir("refused-write");
        std::fs::write(dir.join("network-salt"), b"substituted").unwrap();
        let settings = salted_pool("refused");
        let endpoints = super::super::effective_relay_endpoints(&settings);
        let identity = profile_identity(&settings, &endpoints);
        let session =
            Session::prepare_in(&settings, &endpoints, Some(dir.clone()), SystemTime::now())
                .unwrap()
                .unwrap();
        assert_eq!(session.order(), &[0, 1], "the session still opens");
        session
            .shared
            .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
        assert!(
            !memory_file(&dir, &identity).exists(),
            "a refused salt must not write carrier memory"
        );
        assert_eq!(
            std::fs::read(dir.join("network-salt")).unwrap(),
            b"substituted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rotation clears the memory of a process that is already running, not
    /// only the files: the next session starts from an empty controller, so
    /// the old records cannot be written back. The key is pinned so that a
    /// record that survived would still match.
    #[cfg(unix)]
    #[test]
    fn salt_rotation_resets_the_live_controller() {
        let dir = memory_test_dir("rotate-live");
        let settings = salted_pool("rotate");
        let endpoints = super::super::effective_relay_endpoints(&settings);
        let identity = profile_identity(&settings, &endpoints);
        let network = NetworkKey::derive(&[5; 32], &[b"rotation"]);
        set_test_network(&settings, network);
        let start = SystemTime::now();
        let first = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), start)
            .unwrap()
            .unwrap();
        first
            .shared
            .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
        assert!(memory_file(&dir, &identity).exists());
        let old = first.shared.controller.clone();
        drop(first);
        let same = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), start)
            .unwrap()
            .unwrap();
        assert_eq!(same.order(), &[1, 0], "the same salt keeps the memory");
        drop(same);
        let later = start + aegis_client::carrier_session::NETWORK_SALT_ROTATION;
        let second = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
            .unwrap()
            .unwrap();
        assert!(!memory_file(&dir, &identity).exists(), "files are wiped");
        assert_eq!(second.order(), &[0, 1], "memory survived rotation");
        assert!(
            !Arc::ptr_eq(&old, &second.shared.controller),
            "the pre-rotation controller is still live"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rotation test drops the pre-rotation session first. A session that
    /// is still alive holds the old controller and can write it back after
    /// the salt file and the memory have moved on.
    #[cfg(unix)]
    #[test]
    fn a_live_session_does_not_write_memory_after_salt_rotation() {
        let dir = memory_test_dir("rotate-live-write");
        let settings = salted_pool("rotate-write");
        let endpoints = super::super::effective_relay_endpoints(&settings);
        let identity = profile_identity(&settings, &endpoints);
        let network = NetworkKey::derive(&[9; 32], &[b"live-rotation"]);
        set_test_network(&settings, network);
        let start = SystemTime::now();
        let old = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), start)
            .unwrap()
            .unwrap();
        old.shared
            .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
        assert!(memory_file(&dir, &identity).exists());
        let later = start + aegis_client::carrier_session::NETWORK_SALT_ROTATION;
        let rotated = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
            .unwrap()
            .unwrap();
        assert!(!memory_file(&dir, &identity).exists(), "files are wiped");
        assert_eq!(rotated.order(), &[0, 1]);
        old.shared
            .record_now(1, CarrierOutcome::Failed(CarrierSignal::HandshakeReset));
        assert!(
            !memory_file(&dir, &identity).exists(),
            "the pre-rotation session wrote its memory back"
        );
        rotated
            .shared
            .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
        assert!(
            memory_file(&dir, &identity).exists(),
            "the session on the current salt still writes"
        );
        let again = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
            .unwrap()
            .unwrap();
        assert_eq!(again.order(), &[1, 0]);
        drop(old);
        let after_drop = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
            .unwrap()
            .unwrap();
        assert_eq!(
            after_drop.order(),
            &[1, 0],
            "dropping the pre-rotation session replaced the current memory"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refused_salt_skips_memory_and_still_builds_the_session() {
        let dir = memory_test_dir("salt");
        std::fs::write(dir.join("network-salt"), b"substituted").unwrap();
        let off = CarrierFailoverSettings::default();
        assert!(matches!(
            salt_choice(&off, Some(&dir), std::time::SystemTime::now()),
            SaltChoice::Process
        ));
        let on = CarrierFailoverSettings {
            persistent_network_salt: true,
            ..CarrierFailoverSettings::default()
        };
        assert!(matches!(
            salt_choice(&on, Some(&dir), std::time::SystemTime::now()),
            SaltChoice::Refused
        ));
        assert!(matches!(
            salt_choice(&on, None, std::time::SystemTime::now()),
            SaltChoice::Refused
        ));
        let identity = rand::random::<[u8; 32]>();
        let shared = controller(identity, &on, 2, None, None).unwrap();
        assert_eq!(
            shared
                .lock()
                .unwrap()
                .plan(NetworkKey::UNKNOWN, Instant::now())
                .order,
            vec![0, 1]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
