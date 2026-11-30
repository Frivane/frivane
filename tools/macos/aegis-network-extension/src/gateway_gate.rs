//! B-06 macOS LAN gateway, step G2: the provider's gateway gate.
//!
//! The provider admits a packet from the utun by its source (design §5.4):
//!
//! - the tunnel's own addresses (`198.19.255.1`, `fd00:ae61::1`): the
//!   Mac's own flows, always, exactly as before;
//! - an IPv4 source inside the admitted client CIDRs (and not the
//!   bridge's own, network or broadcast address): a gateway client, only
//!   while the gate is open and within its per-source budget;
//! - any other source.
//!
//! **Gateway mode off (the default) changes nothing.** With no scope
//! configured every packet is admitted as before; a source other than the
//! tunnel's own is only counted (`foreign_observed`), never dropped, so
//! the existing provider behaviour is unchanged (owner invariant). The
//! design's all-mode source check (§5.4 item 1) is therefore observation
//! only while gateway mode is off; see the design note's §11 status.
//!
//! With a scope configured (the root helper's heartbeat), every other
//! source is dropped, IPv6 from the LAN included (D3), and engine output
//! to a client is delivered only while the gate is open.
//!
//! The gate is the B-14 lease: it is open only while the helper's last
//! heartbeat is at most [`PROVIDER_LEASE_MS`] old. The session's own
//! PolicyAck lease is enforced by the bridge (`LeasedPacketBridge`), which
//! seals every packet when it lapses. When the gate closes (lapse,
//! opt-out, a new scope) its generation advances, and the packet device
//! aborts every LAN flow its engine holds (RST towards the engine), so held
//! flows die instead of resuming later (B-14 A06).
//!
//! The per-packet path takes no lock and allocates nothing for the Mac's
//! own packets; a gateway client's packet takes the quota lock.
use crate::gateway_pf::TunnelIdentity;
use crate::gateway_scope::{
    admit_authority, AuthorityPolicy, GatewayCapability, GatewayScope, Ipv4Net, LanGeneration,
    BUILD_AUTHORITY_POLICY,
};
use crate::gateway_wire::{HeartbeatMode, HeartbeatReport, HeartbeatRequest, PROVIDER_LEASE_MS};
use crate::policy::{INTERFACE_V4, INTERFACE_V6};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
        Mutex,
    },
};

/// Client CIDRs the gate holds (the scope's maximum).
pub const MAX_GATE_CIDRS: usize = crate::gateway_scope::MAX_CLIENT_CIDRS;
/// The lease in nanoseconds of the bridge clock.
pub const LEASE_NS: u64 = PROVIDER_LEASE_MS * 1_000_000;
/// Per-source budget: bytes per second.
pub const QUOTA_BYTES_PER_SEC: u64 = 16 * 1024 * 1024;
/// Per-source budget: new TCP connections (SYN without ACK) per second.
pub const QUOTA_SYNS_PER_SEC: u32 = 64;
/// LAN sources budgeted at once; a further active source is dropped.
pub const QUOTA_SOURCES: usize = 64;
const SECOND_NS: u64 = 1_000_000_000;
const SNAPSHOT_ATTEMPTS: usize = 3;

/// One packet's source, judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceVerdict {
    /// The tunnel's own address: admitted, unchanged.
    Local,
    /// Gateway mode off and another source: admitted and counted only.
    ForeignObserved,
    /// A gateway client while the gate is open: admitted.
    Gateway,
    /// A gateway client while the gate is closed: dropped.
    GatewayClosed,
    /// A gateway client over its budget: dropped.
    Quota,
    /// Gateway mode on and any other source: dropped.
    Foreign,
}

impl SourceVerdict {
    pub fn admitted(self) -> bool {
        matches!(self, Self::Local | Self::ForeignObserved | Self::Gateway)
    }
}

/// Counter slots, in `COUNTERS` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    ForeignObserved,
    GatewayAdmitted,
    GatewayClosed,
    Quota,
    Foreign,
    OutputDropped,
    FlowsAborted,
    TornSnapshot,
}

pub const COUNTERS: [(Counter, &str); 8] = [
    (Counter::ForeignObserved, "foreign_observed"),
    (Counter::GatewayAdmitted, "gateway_admitted"),
    (Counter::GatewayClosed, "gateway_closed_drop"),
    (Counter::Quota, "quota_drop"),
    (Counter::Foreign, "foreign_drop"),
    (Counter::OutputDropped, "output_drop"),
    (Counter::FlowsAborted, "flows_aborted"),
    (Counter::TornSnapshot, "torn_snapshot"),
];

#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    address: u32,
    window_ns: u64,
    bytes: u64,
    syns: u32,
    last_ns: u64,
}

/// The configured scope as the per-packet path reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Snapshot {
    configured: bool,
    count: usize,
    cidrs: [(u32, u32); MAX_GATE_CIDRS],
    own: [u32; 3],
}

const UNCONFIGURED: Snapshot = Snapshot {
    configured: false,
    count: 0,
    cidrs: [(0, 0); MAX_GATE_CIDRS],
    own: [0; 3],
};

pub struct GatewayGate {
    /// Seqlock version: odd while the single writer updates the fields.
    version: AtomicU64,
    configured: AtomicBool,
    count: AtomicU8,
    networks: [AtomicU32; MAX_GATE_CIDRS],
    masks: [AtomicU32; MAX_GATE_CIDRS],
    own: [AtomicU32; 3],
    /// The scope digest's first 8 bytes, to tell a new scope from a renewal.
    digest_prefix: AtomicU64,
    /// Bridge clock of the last admitted heartbeat; 0 is none.
    last_heartbeat_ns: AtomicU64,
    /// Advances whenever admitted flows must end.
    generation: AtomicU64,
    /// The open state the last observer saw, for lapse detection.
    seen_open: AtomicBool,
    writer: Mutex<()>,
    /// Last scope `write` finished publishing. A torn seqlock read of DNS
    /// policy uses this instead of an empty client list, which would let a
    /// LAN client receive AAAA while the gate is configured.
    stable: Mutex<Snapshot>,
    quota: Mutex<[Slot; QUOTA_SOURCES]>,
    counters: [AtomicU64; COUNTERS.len()],
    /// G3: the leak guard's allowance this gate configures and renews.
    guard: Option<&'static crate::gateway_guard::GatewayGuard>,
}

impl Default for GatewayGate {
    fn default() -> Self {
        Self::new()
    }
}

/// The provider's one gate, driving the leak guard's one allowance.
pub static GATEWAY_GATE: GatewayGate =
    GatewayGate::with_guard(&crate::gateway_guard::GATEWAY_GUARD);

/// Both durable records must be verified absent to restore OFF. The marker
/// covers a provider restart between its Hold acknowledgement and the helper's
/// journal write; the journal covers upgrades from the original helper.
pub fn boot_enabled(
    journal: Result<Option<Vec<u8>>, &'static str>,
    marker: Result<Option<Vec<u8>>, &'static str>,
) -> bool {
    !matches!((journal, marker), (Ok(None), Ok(None)))
}

fn ipv4_src(packet: &[u8]) -> Option<Ipv4Addr> {
    (packet.first()? >> 4 == 4 && packet.len() >= 20)
        .then(|| Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]))
}

fn ipv4_dst(packet: &[u8]) -> Option<Ipv4Addr> {
    (packet.first()? >> 4 == 4 && packet.len() >= 20)
        .then(|| Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]))
}

fn ipv6_addr(packet: &[u8], at: usize) -> Option<Ipv6Addr> {
    if packet.first()? >> 4 != 6 || packet.len() < 40 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&packet[at..at + 16]);
    Some(Ipv6Addr::from(octets))
}

/// A TCP SYN without ACK in an unfragmented IPv4 packet.
fn ipv4_syn(packet: &[u8]) -> bool {
    let header = usize::from(packet[0] & 15) * 4;
    packet[9] == 6
        && u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff == 0
        && packet
            .get(header + 13)
            .is_some_and(|flags| flags & 0x12 == 0x02)
}

impl GatewayGate {
    /// Startup seam: restored durable opt-in must not be mistaken for OFF.
    pub fn bootstrap(&self, enabled: bool) {
        self.last_heartbeat_ns.store(0, Ordering::Release);
        self.write(enabled, &[], None, 0);
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Some(guard) = self.guard {
            guard.bootstrap(enabled);
        }
    }

    pub const fn new() -> Self {
        Self::with_guard_option(None)
    }

    /// A gate that also configures and renews `guard` (G3).
    pub const fn with_guard(guard: &'static crate::gateway_guard::GatewayGuard) -> Self {
        Self::with_guard_option(Some(guard))
    }

    const fn with_guard_option(guard: Option<&'static crate::gateway_guard::GatewayGuard>) -> Self {
        Self {
            version: AtomicU64::new(0),
            configured: AtomicBool::new(false),
            count: AtomicU8::new(0),
            networks: [const { AtomicU32::new(0) }; MAX_GATE_CIDRS],
            masks: [const { AtomicU32::new(0) }; MAX_GATE_CIDRS],
            own: [const { AtomicU32::new(0) }; 3],
            digest_prefix: AtomicU64::new(0),
            last_heartbeat_ns: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            seen_open: AtomicBool::new(false),
            writer: Mutex::new(()),
            stable: Mutex::new(UNCONFIGURED),
            quota: Mutex::new(
                [Slot {
                    address: 0,
                    window_ns: 0,
                    bytes: 0,
                    syns: 0,
                    last_ns: 0,
                }; QUOTA_SOURCES],
            ),
            counters: [const { AtomicU64::new(0) }; COUNTERS.len()],
            guard,
        }
    }

    fn count(&self, counter: Counter) {
        self.counters[counter as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn counters(&self) -> [u64; COUNTERS.len()] {
        std::array::from_fn(|i| self.counters[i].load(Ordering::Relaxed))
    }

    /// The configured scope, or `None` when the seqlock stayed torn (read
    /// as configured with no client: fail closed).
    fn snapshot(&self) -> Option<Snapshot> {
        for _ in 0..SNAPSHOT_ATTEMPTS {
            let before = self.version.load(Ordering::Acquire);
            if before & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let configured = self.configured.load(Ordering::Relaxed);
            let mut snapshot = Snapshot {
                configured,
                ..UNCONFIGURED
            };
            if configured {
                snapshot.count =
                    usize::from(self.count.load(Ordering::Relaxed)).min(MAX_GATE_CIDRS);
                for i in 0..snapshot.count {
                    snapshot.cidrs[i] = (
                        self.networks[i].load(Ordering::Relaxed),
                        self.masks[i].load(Ordering::Relaxed),
                    );
                }
                for (i, own) in self.own.iter().enumerate() {
                    snapshot.own[i] = own.load(Ordering::Relaxed);
                }
            }
            std::sync::atomic::fence(Ordering::Acquire);
            if self.version.load(Ordering::Relaxed) == before {
                return Some(snapshot);
            }
        }
        self.count(Counter::TornSnapshot);
        None
    }

    fn write(
        &self,
        configured: bool,
        clients: &[Ipv4Net],
        lan: Option<&LanGeneration>,
        digest: u64,
    ) {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.version.fetch_add(1, Ordering::AcqRel);
        std::sync::atomic::fence(Ordering::Release);
        self.configured.store(configured, Ordering::Relaxed);
        let count = clients.len().min(MAX_GATE_CIDRS);
        self.count.store(count as u8, Ordering::Relaxed);
        let mut published = Snapshot {
            configured,
            count,
            ..UNCONFIGURED
        };
        for (i, cidr) in clients.iter().take(count).enumerate() {
            let mask = if cidr.prefix() == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(cidr.prefix()))
            };
            let network = u32::from(cidr.network());
            self.networks[i].store(network, Ordering::Relaxed);
            self.masks[i].store(mask, Ordering::Relaxed);
            published.cidrs[i] = (network, mask);
        }
        let own = lan.map_or([0; 3], |lan| {
            [
                u32::from(lan.address),
                u32::from(lan.subnet.network()),
                u32::from(lan.subnet.broadcast()),
            ]
        });
        for (slot, value) in self.own.iter().zip(own) {
            slot.store(value, Ordering::Relaxed);
        }
        published.own = own;
        self.digest_prefix.store(digest, Ordering::Relaxed);
        // The seqlock goes even before `stable` moves. A read that tears
        // while the version is still odd keeps the previous scope, so an
        // already configured gateway stays IPv4-only through the update.
        self.version.fetch_add(1, Ordering::Release);
        *self
            .stable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = published;
    }

    /// Whether gateway mode is configured (a heartbeat admitted a scope
    /// and no close followed).
    pub fn configured(&self) -> bool {
        self.snapshot().is_none_or(|s| s.configured)
    }

    /// DNS policy applies only to LAN sources, never the Mac's resolver.
    ///
    /// A torn seqlock read is the last scope a `write` finished, not an
    /// empty client list. An already configured gateway therefore stays
    /// IPv4-only for its clients, the same way `admit_destination` refuses
    /// a torn snapshot instead of delivering the packet.
    pub fn dns_ipv4_only(&self, source: std::net::IpAddr) -> bool {
        let std::net::IpAddr::V4(source) = source else {
            return false;
        };
        let snapshot = self.snapshot().unwrap_or_else(|| self.stable_scope());
        snapshot.configured && Self::client(&snapshot, u32::from(source))
    }

    fn stable_scope(&self) -> Snapshot {
        *self
            .stable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// One admitted heartbeat for `scope` at `now_ns`. A new scope (or a
    /// new bridge generation) replaces the old one and ends every flow
    /// admitted under it.
    pub fn admit_heartbeat(&self, scope: &GatewayScope, lan: &LanGeneration, now_ns: u64) {
        let digest = scope.digest();
        let prefix = u64::from_str_radix(&digest[..16], 16).unwrap_or(1) ^ u64::from(lan.index);
        let current = self.snapshot();
        let same = current.is_some_and(|s| s.configured)
            && self.digest_prefix.load(Ordering::Relaxed) == prefix
            && current.is_some_and(|s| s.own[0] == u32::from(lan.address));
        if !same {
            self.write(true, &scope.lan.client_cidrs, Some(lan), prefix);
            self.generation.fetch_add(1, Ordering::AcqRel);
            if let Some(guard) = self.guard {
                guard.configure(&guard_config(scope, lan));
            }
        }
        self.last_heartbeat_ns
            .store(now_ns.max(1), Ordering::Release);
        if let Some(guard) = self.guard {
            guard.renew(crate::gateway_guard::now_ns());
            guard.bootstrap(false);
        }
    }

    /// Opt-out or lock: the gate closes now and forgets the scope; every
    /// admitted flow ends.
    pub fn close(&self) {
        if let Some(guard) = self.guard {
            guard.close();
        }
        self.last_heartbeat_ns.store(0, Ordering::Release);
        self.write(false, &[], None, 0);
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.seen_open.store(false, Ordering::Release);
    }

    /// Open: configured and the last heartbeat at most 500 ms old.
    pub fn open_at(&self, now_ns: u64) -> bool {
        let last = self.last_heartbeat_ns.load(Ordering::Acquire);
        last != 0 && now_ns >= last && now_ns - last <= LEASE_NS && self.configured()
    }

    /// The generation after observing the gate at `now()`: a lapse of an
    /// open gate advances it (once), so the device aborts LAN flows. The
    /// clock is read only while a heartbeat exists or the gate was open.
    pub fn observe(&self, now: impl FnOnce() -> u64) -> u64 {
        if self.last_heartbeat_ns.load(Ordering::Acquire) != 0
            || self.seen_open.load(Ordering::Acquire)
        {
            let open = self.open_at(now());
            if self.seen_open.swap(open, Ordering::AcqRel) && !open {
                self.generation.fetch_add(1, Ordering::AcqRel);
            }
        }
        self.generation.load(Ordering::Acquire)
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn client(snapshot: &Snapshot, address: u32) -> bool {
        !snapshot.own.contains(&address)
            && snapshot.cidrs[..snapshot.count]
                .iter()
                .any(|(network, mask)| address & mask == *network)
    }

    /// The source verdict for one packet read from the utun. `now` is read
    /// only for a gateway client.
    pub fn judge_source(&self, packet: &[u8], now: impl FnOnce() -> u64) -> SourceVerdict {
        let local = match packet.first().map(|b| b >> 4) {
            Some(4) => ipv4_src(packet) == Some(INTERFACE_V4),
            Some(6) => ipv6_addr(packet, 8) == Some(INTERFACE_V6),
            _ => false,
        };
        if local {
            return SourceVerdict::Local;
        }
        let Some(snapshot) = self.snapshot() else {
            self.count(Counter::Foreign);
            return SourceVerdict::Foreign;
        };
        if !snapshot.configured {
            self.count(Counter::ForeignObserved);
            return SourceVerdict::ForeignObserved;
        }
        let Some(source) = ipv4_src(packet) else {
            self.count(Counter::Foreign);
            return SourceVerdict::Foreign;
        };
        if !Self::client(&snapshot, u32::from(source)) {
            self.count(Counter::Foreign);
            return SourceVerdict::Foreign;
        }
        let now = now();
        if !self.open_at(now) {
            self.count(Counter::GatewayClosed);
            return SourceVerdict::GatewayClosed;
        }
        if !self.within_budget(u32::from(source), packet, now) {
            self.count(Counter::Quota);
            return SourceVerdict::Quota;
        }
        self.count(Counter::GatewayAdmitted);
        SourceVerdict::Gateway
    }

    fn within_budget(&self, address: u32, packet: &[u8], now: u64) -> bool {
        let mut slots = self
            .quota
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = match slots
            .iter()
            .position(|s| s.address == address && s.last_ns != 0)
        {
            Some(at) => at,
            None => {
                // A free slot, or the one idle longest (over a second).
                let free = slots
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.last_ns == 0 || now.saturating_sub(s.last_ns) > SECOND_NS)
                    .min_by_key(|(_, s)| s.last_ns)
                    .map(|(i, _)| i);
                let Some(at) = free else {
                    return false;
                };
                slots[at] = Slot {
                    address,
                    window_ns: now,
                    ..Slot::default()
                };
                at
            }
        };
        let slot = &mut slots[at];
        if now.saturating_sub(slot.window_ns) >= SECOND_NS {
            slot.window_ns = now;
            slot.bytes = 0;
            slot.syns = 0;
        }
        slot.last_ns = now.max(1);
        let syn = ipv4_syn(packet);
        if slot.bytes + packet.len() as u64 > QUOTA_BYTES_PER_SEC
            || (syn && slot.syns >= QUOTA_SYNS_PER_SEC)
        {
            return false;
        }
        slot.bytes += packet.len() as u64;
        slot.syns += u32::from(syn);
        true
    }

    /// Whether the engine may deliver `packet` to the OS. Gateway mode off:
    /// always (unchanged). On: to the tunnel's own addresses, or to a
    /// gateway client while the gate is open.
    pub fn admit_destination(&self, packet: &[u8], now: impl FnOnce() -> u64) -> bool {
        let local = match packet.first().map(|b| b >> 4) {
            Some(4) => ipv4_dst(packet) == Some(INTERFACE_V4),
            Some(6) => ipv6_addr(packet, 24) == Some(INTERFACE_V6),
            _ => false,
        };
        if local {
            return true;
        }
        let admitted = match self.snapshot() {
            Some(snapshot) if !snapshot.configured => return true,
            Some(snapshot) => {
                ipv4_dst(packet).is_some_and(|dst| Self::client(&snapshot, u32::from(dst)))
                    && self.open_at(now())
            }
            None => false,
        };
        if !admitted {
            self.count(Counter::OutputDropped);
        }
        admitted
    }

    pub fn note_aborted(&self, flows: usize) {
        self.counters[Counter::FlowsAborted as usize].fetch_add(flows as u64, Ordering::Relaxed);
    }
}

/// The leak guard's allowance for `scope` on `lan`: the physical members
/// its port scopes name (schema 2), their MAC lists, the client CIDRs and
/// the bridge's own addresses. A schema-1 scope names no member.
pub fn guard_config(
    scope: &GatewayScope,
    lan: &LanGeneration,
) -> crate::gateway_guard::GuardConfig {
    crate::gateway_guard::GuardConfig {
        members: scope
            .lan
            .port_scopes
            .iter()
            .flatten()
            .map(|port| crate::gateway_guard::Member {
                name: port.port.clone(),
                macs: port.source_macs.iter().map(|mac| mac.0).collect(),
            })
            .collect(),
        clients: scope
            .lan
            .client_cidrs
            .iter()
            .map(|cidr| (cidr.network(), cidr.prefix()))
            .collect(),
        own: [lan.address, lan.subnet.network(), lan.subnet.broadcast()],
    }
}

/// The provider's answer to one helper heartbeat. `peer_euid` is the
/// connection's (the helper runs as root); `session_ready` is the newest
/// session's phase; `tunnel` the provider's own utun; `capability` the
/// issuer capability the held profile carries, when any.
#[allow(clippy::too_many_arguments)] // Each argument binds a distinct admission fact.
pub fn answer_heartbeat(
    gate: &GatewayGate,
    request: &[u8],
    scope: &[u8],
    peer_euid: Option<u32>,
    session_ready: bool,
    tunnel: Option<TunnelIdentity>,
    capability: Option<&GatewayCapability>,
    policy: AuthorityPolicy,
    now_ns: u64,
) -> Result<HeartbeatReport, &'static str> {
    if peer_euid != Some(0) {
        return Err("gateway_peer_not_root");
    }
    let request = HeartbeatRequest::decode(request)?;
    if request == HeartbeatRequest::hold() && scope.is_empty() {
        gate.bootstrap(true);
        return Ok(HeartbeatReport {
            gate_open: false,
            reason: "gateway_held".into(),
            seq: request.seq,
            tunnel: None,
            authority: None,
        });
    }
    if request == HeartbeatRequest::off() && scope.is_empty() {
        gate.close();
        return Ok(HeartbeatReport {
            gate_open: false,
            reason: "gateway_off".into(),
            seq: request.seq,
            tunnel: None,
            authority: None,
        });
    }
    let scope = GatewayScope::parse(scope)?;
    if scope.digest() != request.scope_sha256 {
        return Err("gateway_scope_digest_mismatch");
    }
    let lan = LanGeneration::parse_key(&request.lan)?;
    if lan.name != scope.lan.interface
        || scope
            .lan
            .client_cidrs
            .iter()
            .any(|cidr| !cidr.subnet_of(&lan.subnet))
    {
        return Err("gateway_lan_scope_mismatch");
    }
    if request.mode == HeartbeatMode::Close {
        gate.close();
        return Ok(HeartbeatReport {
            gate_open: false,
            reason: "gateway_closed".into(),
            seq: request.seq,
            tunnel: None,
            authority: None,
        });
    }
    if request.mode == HeartbeatMode::Hold {
        gate.bootstrap(true);
        return Ok(HeartbeatReport {
            gate_open: false,
            reason: "gateway_held".into(),
            seq: request.seq,
            tunnel: None,
            authority: None,
        });
    }
    let authority = match admit_authority(&scope, capability, policy) {
        Ok(authority) => authority,
        Err(code) => {
            gate.bootstrap(true);
            return Err(code);
        }
    };
    if session_ready && tunnel.is_some() {
        gate.admit_heartbeat(&scope, &lan, now_ns);
    } else {
        gate.bootstrap(true);
        // Admit is sent only after the helper's strict CLOSED self-test. Let
        // the Mac establish its relay under the ordinary leak guard; otherwise
        // a boot-wide WAN drop would deadlock Ready -> ADMITTED. LAN source
        // admission stays closed (no heartbeat lease and no client CIDRs).
        if let Some(guard) = gate.guard {
            guard.helper_confirmed_closed(&guard_config(&scope, &lan));
        }
    }
    let (gate_open, reason) = match (&tunnel, session_ready) {
        (_, false) => (false, "session_not_ready"),
        (None, true) => (false, "tunnel_unidentified"),
        (Some(_), true) => (gate.open_at(now_ns), "gate_open"),
    };
    Ok(HeartbeatReport {
        gate_open,
        reason: reason.into(),
        seq: request.seq,
        tunnel: gate_open.then_some(tunnel).flatten(),
        authority: gate_open.then_some(authority),
    })
}

/// Native durable boundary, also exercised with an inert persistence backend.
/// No live admission happens until validation and durable persistence succeed.
#[allow(clippy::too_many_arguments)] // Same admission facts, plus the callback that persists before any live admit.
pub fn answer_durable(
    gate: &GatewayGate,
    request: &[u8],
    scope: &[u8],
    peer_euid: Option<u32>,
    session_ready: bool,
    tunnel: Option<TunnelIdentity>,
    capability: Option<&GatewayCapability>,
    policy: AuthorityPolicy,
    now_ns: u64,
    persist: impl FnOnce(HeartbeatMode) -> Result<(), &'static str>,
) -> Result<HeartbeatReport, &'static str> {
    let validation = answer_heartbeat(
        &GatewayGate::new(),
        request,
        scope,
        peer_euid,
        session_ready,
        tunnel.clone(),
        capability,
        policy,
        now_ns,
    );
    if let Err(code) = validation {
        if peer_euid == Some(0) {
            gate.bootstrap(true);
        }
        return Err(code);
    }
    let mode = HeartbeatRequest::decode(request)?.mode;
    if mode == HeartbeatMode::Hold {
        gate.bootstrap(true);
    }
    if let Err(code) = persist(mode) {
        gate.bootstrap(true);
        return Err(code);
    }
    answer_heartbeat(
        gate,
        request,
        scope,
        peer_euid,
        session_ready,
        tunnel,
        capability,
        policy,
        now_ns,
    )
}

/// `answer_heartbeat` under this build's policy (D2).
pub fn build_policy() -> AuthorityPolicy {
    BUILD_AUTHORITY_POLICY
}

#[cfg(test)]
#[path = "gateway_gate_tests.rs"]
mod tests;
