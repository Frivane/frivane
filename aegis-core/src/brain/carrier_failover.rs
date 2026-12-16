//! Ordered carrier failover for one admitted relay profile (carrier-program D3).
//!
//! The candidate list is the profile's explicit, ordered carrier pool (for a
//! device-enrolled profile: numeric relay pins such as a direct H2 relay
//! followed by a CDN edge). This module keeps, per access network, a circuit
//! breaker for each candidate and turns it into an attempt order:
//!
//! - closed carriers first, in profile order, so the preferred carrier wins
//!   whenever it is usable;
//! - a carrier whose cooldown expired is retried as a single-flight trial
//!   ahead of the fallback, so traffic returns to the preferred carrier after
//!   it recovers, while concurrent sessions keep using the fallback;
//! - carriers in cooldown are kept as a last resort, never removed, so stale
//!   state cannot by itself cause an outage.
//!
//! It is pure and deterministic: callers supply the clock and the network
//! identity. It never adds a carrier, authorizes a destination, chooses a
//! transport family or produces a native-egress outcome. When every carrier
//! fails, the caller's existing fail-closed terminal applies unchanged.
//! Pre-authentication signals may advance the same session to the next
//! carrier; post-authentication signals only affect later sessions because an
//! authenticated stream is never replayed. `export_memory` / `import_memory`
//! are the whole on-disk record for one profile: carrier indexes and the
//! salted network key only. A file that does not match is refused whole.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// Upper bound on the explicit candidate list (matches the relay pool bound).
pub const MAX_CARRIERS: usize = 16;
/// On-disk memory is one JSON object, replaced wholly. A larger file is refused.
pub const MAX_MEMORY_BYTES: usize = 16 * 1024;
const MEMORY_SCHEMA: u8 = 2;
/// A remembered network untouched for longer than this is not written, and a
/// file holding one is refused.
const MAX_MEMORY_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

fn default_base_cooldown_ms() -> u64 {
    5_000
}
fn default_max_cooldown_ms() -> u64 {
    300_000
}
fn default_degraded_threshold() -> u8 {
    2
}
fn default_liveness_interval_ms() -> u64 {
    20_000
}
fn default_liveness_timeout_ms() -> u64 {
    10_000
}
fn default_collapse_rtt_ms() -> u64 {
    4_000
}
fn default_max_networks() -> u16 {
    16
}
fn is_false(value: &bool) -> bool {
    !*value
}

/// Public, digest-bound failover policy. Every field has a conservative
/// default, so `{}` is the default policy. Unknown fields are refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierFailoverSettings {
    /// First cooldown after a blocking signal; doubles per consecutive failure.
    #[serde(default = "default_base_cooldown_ms")]
    pub base_cooldown_ms: u64,
    /// Cooldown ceiling. Bounds both the backoff and the recovery delay.
    #[serde(default = "default_max_cooldown_ms")]
    pub max_cooldown_ms: u64,
    /// Consecutive post-authentication degradations (freeze, collapse,
    /// carrier reset) that open the breaker for later sessions.
    #[serde(default = "default_degraded_threshold")]
    pub degraded_threshold: u8,
    /// Period of the outer HTTP/2 PING liveness probe on an open session.
    /// `0` disables the probe (no post-authentication freeze detection).
    #[serde(default = "default_liveness_interval_ms")]
    pub liveness_interval_ms: u64,
    /// A PING without PONG for this long is a session freeze; the frozen
    /// session is closed (never replayed) so its owner reconnects.
    #[serde(default = "default_liveness_timeout_ms")]
    pub liveness_timeout_ms: u64,
    /// A PONG slower than this is a throughput-collapse signal.
    #[serde(default = "default_collapse_rtt_ms")]
    pub collapse_rtt_ms: u64,
    /// Bounded per-network memory (least recently used network is evicted).
    #[serde(default = "default_max_networks")]
    pub max_networks: u16,
    /// Keep the network-key salt in the memory directory. Default is off:
    /// each process draws its own salt, and a restart does not reuse it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub persistent_network_salt: bool,
}

impl Default for CarrierFailoverSettings {
    fn default() -> Self {
        Self {
            base_cooldown_ms: default_base_cooldown_ms(),
            max_cooldown_ms: default_max_cooldown_ms(),
            degraded_threshold: default_degraded_threshold(),
            liveness_interval_ms: default_liveness_interval_ms(),
            liveness_timeout_ms: default_liveness_timeout_ms(),
            collapse_rtt_ms: default_collapse_rtt_ms(),
            max_networks: default_max_networks(),
            persistent_network_salt: false,
        }
    }
}

impl CarrierFailoverSettings {
    pub fn validate(&self) -> Result<(), String> {
        if !(100..=60_000).contains(&self.base_cooldown_ms)
            || !(self.base_cooldown_ms..=3_600_000).contains(&self.max_cooldown_ms)
            || !(1..=8).contains(&self.degraded_threshold)
            || !(self.liveness_interval_ms == 0
                || (100..=300_000).contains(&self.liveness_interval_ms))
            || !(100..=60_000).contains(&self.liveness_timeout_ms)
            || !(50..self.liveness_timeout_ms).contains(&self.collapse_rtt_ms)
            || !(1..=64).contains(&self.max_networks)
        {
            return Err("carrier failover policy is outside its bounds".into());
        }
        Ok(())
    }

    pub fn liveness_enabled(&self) -> bool {
        self.liveness_interval_ms > 0
    }

    fn cooldown(&self, level: u8) -> Duration {
        let factor = 1u64.checked_shl(u32::from(level)).unwrap_or(u64::MAX);
        Duration::from_millis(
            self.base_cooldown_ms
                .saturating_mul(factor)
                .min(self.max_cooldown_ms),
        )
    }
}

/// Opaque identity of the current access network. Platforms derive it from
/// local routing facts with a per-process salt; nothing reversible is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetworkKey([u8; 16]);

impl NetworkKey {
    /// No usable routing observation: all sessions share one memory.
    pub const UNKNOWN: Self = Self([0; 16]);

    pub fn derive(salt: &[u8; 32], parts: &[&[u8]]) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"aegis.carrier-failover.network.v1\0");
        hash.update(salt);
        for part in parts {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        let digest = hash.finalize();
        let mut key = [0; 16];
        key.copy_from_slice(&digest[..16]);
        if key == [0; 16] {
            key[0] = 1;
        }
        Self(key)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Short non-reversible label for events (first four bytes).
    pub fn label(&self) -> String {
        if *self == Self::UNKNOWN {
            return "unknown".into();
        }
        hex::encode(&self.0[..4])
    }
}

/// A carrier-health signal. The first five occur before any device identity,
/// invitation or target is sent, so the same session may move on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierSignal {
    /// TCP dial did not complete (SYN dropped or black-holed).
    DialTimeout,
    /// TCP dial refused or unreachable.
    DialRefused,
    /// Outer TLS handshake reset or cut (for example RST after ClientHello or
    /// an SNI-triggered reset). Certificate failures are not this signal.
    HandshakeReset,
    /// Outer carrier did not reach inner authentication in time (slow-loris,
    /// throughput collapse during establishment).
    EstablishmentTimeout,
    /// Edge or origin answered the carrier request with a non-200 status.
    EdgeRefused,
    /// Open session: PING without PONG within the liveness timeout.
    SessionFreeze,
    /// Open session: PONG slower than the collapse threshold.
    ThroughputCollapse,
    /// Open session: the outer carrier connection failed (reset, cut).
    SessionReset,
}

impl CarrierSignal {
    pub const fn pre_auth(self) -> bool {
        matches!(
            self,
            Self::DialTimeout
                | Self::DialRefused
                | Self::HandshakeReset
                | Self::EstablishmentTimeout
                | Self::EdgeRefused
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DialTimeout => "dial_timeout",
            Self::DialRefused => "dial_refused",
            Self::HandshakeReset => "handshake_reset",
            Self::EstablishmentTimeout => "establishment_timeout",
            Self::EdgeRefused => "edge_refused",
            Self::SessionFreeze => "session_freeze",
            Self::ThroughputCollapse => "throughput_collapse",
            Self::SessionReset => "session_reset",
        }
    }
}

/// What one failed open means for the rest of the pool. `Switch` is a block
/// signal and may try the next carrier. `Stop` is a certificate, ECH, identity
/// or any other non-block failure: the session ends, with no next carrier and
/// no path around the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierEstablishDecision {
    Opened,
    Switch(CarrierSignal),
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierOutcome {
    /// Outer carrier and inner device authentication opened the session.
    Opened,
    /// The open session ended cleanly with response bytes and no liveness
    /// complaint. Clears post-authentication degradation.
    Healthy,
    Failed(CarrierSignal),
    /// Nothing about carrier health was learned (local, identity or target
    /// refusal). Releases a reserved recovery trial.
    Neutral,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarrierPlan {
    /// Every carrier exactly once: usable carriers in profile order, then
    /// carriers in cooldown (last resort).
    pub order: Vec<usize>,
    /// A cooled-down carrier reserved for one recovery attempt by this plan.
    pub trial: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarrierTransition {
    CooldownStarted {
        carrier: usize,
        signal: CarrierSignal,
        cooldown: Duration,
    },
    ActiveSwitched {
        from: Option<usize>,
        to: usize,
    },
    Recovered {
        carrier: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierState {
    Closed,
    Cooling { remaining: Duration },
    TrialReady,
    TrialInFlight,
}

#[derive(Clone, Debug, Default)]
struct Breaker {
    level: u8,
    degraded: u8,
    open_until: Option<Instant>,
    /// When this process last opened the breaker. Never written to disk.
    opened_at: Option<Instant>,
    trial: bool,
    last_signal: Option<CarrierSignal>,
}

impl Breaker {
    /// Whether a failure of an attempt begun at `started` is already covered
    /// by the rest that is, or was, in force. A session open since before the
    /// rest is covered only while it lasts: a later degradation is news.
    fn same_batch(&self, signal: CarrierSignal, started: Instant, now: Instant) -> bool {
        self.opened_at.is_some_and(|opened| started < opened)
            && (signal.pre_auth() || self.open_until.is_some_and(|until| now < until))
    }
}

#[derive(Clone, Debug)]
struct NetworkState {
    quic_v2: Vec<quic_v2::State>,
    key: NetworkKey,
    breakers: Vec<Breaker>,
    active: Option<usize>,
    /// Стартовое предпочтение до первого плана трафика; дальше работают пробы.
    startup_preference: Option<usize>,
    touched: Instant,
    /// Возраст до импорта хранится отдельно от монотонной эпохи процесса.
    imported_age: Duration,
}

impl NetworkState {
    fn age(&self, now: Instant) -> Duration {
        self.imported_age
            .saturating_add(now.saturating_duration_since(self.touched))
    }
}

#[derive(Clone, Debug)]
pub struct CarrierFailover {
    settings: CarrierFailoverSettings,
    carriers: usize,
    networks: Vec<NetworkState>,
}

impl CarrierFailover {
    pub fn new(settings: CarrierFailoverSettings, carriers: usize) -> Result<Self, String> {
        settings.validate()?;
        if !(1..=MAX_CARRIERS).contains(&carriers) {
            return Err("carrier failover requires 1 to 16 ordered carriers".into());
        }
        Ok(Self {
            settings,
            carriers,
            networks: Vec::new(),
        })
    }

    pub fn settings(&self) -> &CarrierFailoverSettings {
        &self.settings
    }

    pub fn carriers(&self) -> usize {
        self.carriers
    }

    fn network(&mut self, key: NetworkKey, now: Instant) -> &mut NetworkState {
        self.networks
            .retain(|state| state.age(now).as_millis() <= u128::from(MAX_MEMORY_AGE_MS));
        if let Some(index) = self.networks.iter().position(|n| n.key == key) {
            let state = &mut self.networks[index];
            state.touched = now;
            state.imported_age = Duration::ZERO;
            return state;
        }
        if self.networks.len() >= usize::from(self.settings.max_networks) {
            if let Some((oldest, _)) = self
                .networks
                .iter()
                .enumerate()
                .max_by_key(|(_, n)| n.age(now))
            {
                self.networks.swap_remove(oldest);
            }
        }
        self.networks.push(NetworkState {
            key,
            breakers: vec![Breaker::default(); self.carriers],
            quic_v2: vec![quic_v2::State::default(); self.carriers],
            active: None,
            startup_preference: None,
            touched: now,
            imported_age: Duration::ZERO,
        });
        self.networks.last_mut().expect("just inserted")
    }

    /// Attempt order for one session on `network`. A returned `trial` is
    /// reserved until the caller records an outcome for that carrier (a
    /// `Neutral` outcome releases it without changing its state).
    pub fn plan(&mut self, network: NetworkKey, now: Instant) -> CarrierPlan {
        self.plan_for(network, now, true)
    }

    fn plan_for(&mut self, network: NetworkKey, now: Instant, traffic: bool) -> CarrierPlan {
        let carriers = self.carriers;
        let state = self.network(network, now);
        let mut usable = Vec::with_capacity(carriers);
        let mut last_resort = Vec::new();
        let mut trial = None;
        let preference = if traffic {
            state.startup_preference.take()
        } else {
            state.startup_preference
        };
        let remembered = preference.filter(|&index| state.breakers[index].open_until.is_none());
        if let Some(index) = remembered {
            usable.push(index);
        }
        for (index, breaker) in state.breakers.iter_mut().enumerate() {
            if remembered == Some(index) {
                continue;
            }
            match breaker.open_until {
                None => usable.push(index),
                Some(until) if now < until => last_resort.push((until, index)),
                Some(_) if breaker.trial => last_resort.push((now, index)),
                Some(_) => {
                    if usable.is_empty() && trial.is_none() {
                        // The most preferred usable candidate is recovering:
                        // one session probes it before the fallback.
                        breaker.trial = true;
                        trial = Some(index);
                    }
                    usable.push(index);
                }
            }
        }
        last_resort.sort();
        usable.extend(last_resort.into_iter().map(|(_, index)| index));
        let plan = CarrierPlan {
            order: usable,
            trial,
        };
        explain::planned(state, &plan, remembered, now);
        plan
    }

    /// Подтверждение использует память, оставляя стартовый выбор трафику.
    /// После первого плана трафика возвращается обычный порядок проб.
    pub fn plan_confirmation(&mut self, network: NetworkKey, now: Instant) -> CarrierPlan {
        self.plan_for(network, now, false)
    }

    /// Record one outcome of an attempt that started now.
    pub fn record(
        &mut self,
        network: NetworkKey,
        carrier: usize,
        outcome: CarrierOutcome,
        now: Instant,
    ) -> Vec<CarrierTransition> {
        self.record_attempt(network, carrier, now, outcome, now)
    }

    /// Record one outcome of an attempt that started at `started`. A failure
    /// of an attempt that was already under way when the breaker opened
    /// belongs to the batch that opened it: it neither lengthens the rest nor
    /// releases a trial. Out-of-range carriers are ignored.
    pub fn record_attempt(
        &mut self,
        network: NetworkKey,
        carrier: usize,
        started: Instant,
        outcome: CarrierOutcome,
        now: Instant,
    ) -> Vec<CarrierTransition> {
        if carrier >= self.carriers {
            return Vec::new();
        }
        let settings = self.settings.clone();
        let state = self.network(network, now);
        let mut transitions = Vec::new();
        let breaker = &mut state.breakers[carrier];
        if let CarrierOutcome::Failed(signal) = outcome {
            if breaker.same_batch(signal, started, now) {
                aegis_explain::emit(
                    aegis_explain::Module::Carrier,
                    aegis_explain::Decision::Skipped,
                    aegis_explain::Reason::SameFailureBatch,
                    aegis_explain::Metrics {
                        index: carrier,
                        ..aegis_explain::Metrics::default()
                    },
                );
                return transitions;
            }
        }
        match outcome {
            CarrierOutcome::Neutral => breaker.trial = false,
            CarrierOutcome::Healthy => {
                breaker.trial = false;
                breaker.degraded = 0;
            }
            CarrierOutcome::Opened => {
                let was_open = breaker.open_until.is_some();
                breaker.trial = false;
                breaker.open_until = None;
                breaker.level = 0;
                if was_open {
                    transitions.push(CarrierTransition::Recovered { carrier });
                }
                if state.active != Some(carrier) {
                    transitions.push(CarrierTransition::ActiveSwitched {
                        from: state.active,
                        to: carrier,
                    });
                    state.active = Some(carrier);
                }
            }
            CarrierOutcome::Failed(signal) => {
                breaker.trial = false;
                breaker.last_signal = Some(signal);
                let open = if signal.pre_auth() {
                    true
                } else {
                    breaker.degraded = breaker.degraded.saturating_add(1);
                    breaker.degraded >= settings.degraded_threshold
                };
                if open {
                    let cooldown = settings.cooldown(breaker.level);
                    breaker.level = breaker.level.saturating_add(1).min(32);
                    breaker.degraded = 0;
                    breaker.open_until = now.checked_add(cooldown).or(Some(now));
                    breaker.opened_at = Some(now);
                    transitions.push(CarrierTransition::CooldownStarted {
                        carrier,
                        signal,
                        cooldown,
                    });
                    if state.active == Some(carrier) {
                        state.active = None;
                    }
                    if state.startup_preference == Some(carrier) {
                        state.startup_preference = None;
                    }
                }
            }
        }
        explain::recorded(
            &transitions,
            outcome,
            carrier,
            breaker.degraded,
            settings.degraded_threshold,
            started,
            now,
        );
        transitions
    }

    /// Снять резерв отменённой пробы без исхода и без обновления возраста сети.
    pub fn release_trial(&mut self, network: NetworkKey, carrier: usize) {
        if let Some(breaker) = self
            .networks
            .iter_mut()
            .find(|state| state.key == network)
            .and_then(|state| state.breakers.get_mut(carrier))
        {
            breaker.trial = false;
        }
    }

    pub fn active(&self, network: NetworkKey) -> Option<usize> {
        self.networks
            .iter()
            .find(|n| n.key == network)
            .and_then(|n| n.active)
    }

    pub fn state(&self, network: NetworkKey, carrier: usize, now: Instant) -> CarrierState {
        let Some(breaker) = self
            .networks
            .iter()
            .find(|n| n.key == network)
            .and_then(|n| n.breakers.get(carrier))
        else {
            return CarrierState::Closed;
        };
        match breaker.open_until {
            None => CarrierState::Closed,
            Some(until) if now < until => CarrierState::Cooling {
                remaining: until - now,
            },
            Some(_) if breaker.trial => CarrierState::TrialInFlight,
            Some(_) => CarrierState::TrialReady,
        }
    }

    pub fn last_signal(&self, network: NetworkKey, carrier: usize) -> Option<CarrierSignal> {
        self.networks
            .iter()
            .find(|n| n.key == network)
            .and_then(|n| n.breakers.get(carrier))
            .and_then(|b| b.last_signal)
    }

    pub fn remembered_networks(&self) -> usize {
        self.networks.len()
    }
}

mod explain;
mod memory;
mod path_change;
pub mod quic_v2;

#[cfg(test)]
mod batch_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod network_memory_tests;
