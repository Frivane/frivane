//! B-06 macOS LAN gateway, step G3: the leak guard's gateway allowance
//! (design §5.5).
//!
//! The packet filter sees frames of physical Ethernet members of a sharing
//! bridge (a USB or Thunderbolt Ethernet port that Internet Sharing
//! bridges), but probably not `bridge100` itself nor vmnet's `vmenet*`
//! ([INF], P1-7). While the S20b guard is armed, every non-relay frame on
//! such a member is dropped, which would break an admitted gateway client
//! behind it. This allowance is therefore the only place where B-14's port
//! and MAC scope can be enforced on macOS:
//!
//! - **Off** (gateway mode off, the default): nothing here applies; the
//!   guard decides exactly as before.
//! - **Admitted** (scope configured, the provider's heartbeat lease
//!   fresh): on a configured member, frames to or from an admitted client
//!   (inbound: source in a client CIDR and, when the port has a MAC list,
//!   source MAC in it) are allowed, as are DHCP server traffic, ARP and
//!   EAPOL and the clients' traffic with the Mac's own LAN addresses.
//! - **Not admitted** (scope configured, lease lapsed or never renewed):
//!   on a configured member only link control, DHCP and traffic with the
//!   Mac's own LAN addresses pass, **even while the tunnel gate is Open**,
//!   so a disconnected AEGIS never turns the member into a plain LAN path.
//!
//! IPv6 on a member is dropped in both gateway modes (D3), except IPv6
//! neighbour discovery and MLD, which carry no forwarded traffic.
//!
//! The verdict is pure, bounded and allocation free; state is atomics
//! behind a seqlock with one writer (the provider's heartbeat thread).
use crate::leak_guard::{Direction, Verdict};
use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
        Mutex, OnceLock,
    },
    time::Instant,
};

pub const MAX_MEMBERS: usize = 16;
pub const MAX_CIDRS: usize = 16;
pub const MAX_MACS: usize = 64;
/// The lease, as the provider's gate (500 ms).
pub const LEASE_NS: u64 = 500_000_000;

/// Why a member frame got its gateway verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardReason {
    LinkControl,
    Dhcp,
    Local,
    Client,
    Nd,
    ClientMacRefused,
    NotAdmitted,
    Ipv6,
    Other,
    Malformed,
}

pub const GUARD_REASONS: [(GuardReason, &str); 10] = [
    (GuardReason::LinkControl, "gw_allow_link_control"),
    (GuardReason::Dhcp, "gw_allow_dhcp"),
    (GuardReason::Local, "gw_allow_local"),
    (GuardReason::Client, "gw_allow_client"),
    (GuardReason::Nd, "gw_allow_nd"),
    (GuardReason::ClientMacRefused, "gw_drop_mac"),
    (GuardReason::NotAdmitted, "gw_drop_not_admitted"),
    (GuardReason::Ipv6, "gw_drop_ipv6"),
    (GuardReason::Other, "gw_drop_other"),
    (GuardReason::Malformed, "gw_drop_malformed"),
];

/// One configured member and its MAC list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub macs: Vec<[u8; 6]>,
}

/// The allowance's configuration (from the admitted scope).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardConfig {
    pub members: Vec<Member>,
    /// `(network, mask)` per client CIDR.
    pub clients: Vec<(Ipv4Addr, u8)>,
    /// The bridge's own, network and broadcast addresses.
    pub own: [Ipv4Addr; 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Off = 0,
    Configured = 1,
}

pub struct GatewayGuard {
    boot_closed: AtomicBool,
    version: AtomicU64,
    mode: AtomicU8,
    member_count: AtomicU8,
    members: [[AtomicU64; 2]; MAX_MEMBERS],
    cidr_count: AtomicU8,
    networks: [AtomicU32; MAX_CIDRS],
    masks: [AtomicU32; MAX_CIDRS],
    own: [AtomicU32; 3],
    mac_count: AtomicU8,
    /// MAC in the low 48 bits, member index above.
    macs: [AtomicU64; MAX_MACS],
    /// Members with a MAC list (bit per member).
    mac_scoped: AtomicU32,
    /// Nanoseconds since `base()` of the last renewal; 0 is none.
    renewed: AtomicU64,
    writer: Mutex<()>,
    counters: [AtomicU64; GUARD_REASONS.len()],
}

impl Default for GatewayGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// The provider process's one allowance.
pub static GATEWAY_GUARD: GatewayGuard = GatewayGuard::new();

fn base() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// Nanoseconds of this module's clock (never 0 after the first call).
pub fn now_ns() -> u64 {
    u64::try_from(base().elapsed().as_nanos())
        .unwrap_or(u64::MAX)
        .max(1)
}

fn pack_name(name: &[u8]) -> Option<[u64; 2]> {
    if name.is_empty() || name.len() > 16 {
        return None;
    }
    let mut bytes = [0u8; 16];
    bytes[..name.len()].copy_from_slice(name);
    Some([
        u64::from_le_bytes(bytes[..8].try_into().ok()?),
        u64::from_le_bytes(bytes[8..].try_into().ok()?),
    ])
}

fn mac_word(mac: &[u8; 6]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[..6].copy_from_slice(mac);
    u64::from_le_bytes(bytes)
}

const fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

/// A snapshot for one verdict, on the stack.
struct View {
    member: usize,
    admitted: bool,
    cidrs: [(u32, u32); MAX_CIDRS],
    cidr_count: usize,
    own: [u32; 3],
    mac_scoped: bool,
    macs: [u64; MAX_MACS],
    mac_count: usize,
}

impl GatewayGuard {
    /// Startup seam for durable opt-in, before the helper confirms pf.
    pub fn bootstrap(&self, enabled: bool) {
        self.boot_closed.store(enabled, Ordering::Release);
    }

    pub fn boot_closed(&self) -> bool {
        self.boot_closed.load(Ordering::Acquire)
    }

    pub const fn new() -> Self {
        Self {
            boot_closed: AtomicBool::new(false),
            version: AtomicU64::new(0),
            mode: AtomicU8::new(Mode::Off as u8),
            member_count: AtomicU8::new(0),
            members: [const { [AtomicU64::new(0), AtomicU64::new(0)] }; MAX_MEMBERS],
            cidr_count: AtomicU8::new(0),
            networks: [const { AtomicU32::new(0) }; MAX_CIDRS],
            masks: [const { AtomicU32::new(0) }; MAX_CIDRS],
            own: [const { AtomicU32::new(0) }; 3],
            mac_count: AtomicU8::new(0),
            macs: [const { AtomicU64::new(0) }; MAX_MACS],
            mac_scoped: AtomicU32::new(0),
            renewed: AtomicU64::new(0),
            writer: Mutex::new(()),
            counters: [const { AtomicU64::new(0) }; GUARD_REASONS.len()],
        }
    }

    pub fn counters(&self) -> [u64; GUARD_REASONS.len()] {
        std::array::from_fn(|i| self.counters[i].load(Ordering::Relaxed))
    }

    fn count(&self, reason: GuardReason) {
        self.counters[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Configure the allowance (a new or renewed scope with members). A
    /// scope without physical members leaves the allowance Off: bridge100
    /// and vmnet members are not presented to the filter.
    pub fn configure(&self, config: &GuardConfig) {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.version.fetch_add(1, Ordering::AcqRel);
        let members: Vec<[u64; 2]> = config
            .members
            .iter()
            .take(MAX_MEMBERS)
            .filter_map(|m| pack_name(m.name.as_bytes()))
            .collect();
        let configured = !members.is_empty();
        self.mode.store(
            if configured {
                Mode::Configured
            } else {
                Mode::Off
            } as u8,
            Ordering::Relaxed,
        );
        self.member_count
            .store(members.len() as u8, Ordering::Relaxed);
        for (slot, name) in self.members.iter().zip(&members) {
            slot[0].store(name[0], Ordering::Relaxed);
            slot[1].store(name[1], Ordering::Relaxed);
        }
        let cidrs = config.clients.len().min(MAX_CIDRS);
        self.cidr_count.store(cidrs as u8, Ordering::Relaxed);
        for (i, (network, prefix)) in config.clients.iter().take(cidrs).enumerate() {
            self.networks[i].store(u32::from(*network) & mask(*prefix), Ordering::Relaxed);
            self.masks[i].store(mask(*prefix), Ordering::Relaxed);
        }
        for (slot, address) in self.own.iter().zip(config.own) {
            slot.store(u32::from(address), Ordering::Relaxed);
        }
        let mut count = 0;
        let mut scoped = 0u32;
        for (index, member) in config.members.iter().take(MAX_MEMBERS).enumerate() {
            if !member.macs.is_empty() {
                scoped |= 1 << index;
            }
            for mac in &member.macs {
                if count < MAX_MACS {
                    self.macs[count]
                        .store(mac_word(mac) | ((index as u64) << 48), Ordering::Relaxed);
                    count += 1;
                }
            }
        }
        self.mac_count.store(count as u8, Ordering::Relaxed);
        self.mac_scoped.store(scoped, Ordering::Relaxed);
        self.version.fetch_add(1, Ordering::Release);
    }

    /// The provider's heartbeat lease renewed now.
    pub fn renew(&self, now: u64) {
        self.renewed.store(now.max(1), Ordering::Release);
    }

    /// The helper verified CLOSED/forwarding=0, so the ordinary relay guard
    /// may connect the Mac without admitting any LAN member traffic.
    pub fn helper_confirmed_closed(&self, config: &GuardConfig) {
        self.configure(config);
        self.renewed.store(0, Ordering::Release);
        self.bootstrap(false);
    }

    /// Opt-out: the allowance is Off again.
    pub fn close(&self) {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.version.fetch_add(1, Ordering::AcqRel);
        self.mode.store(Mode::Off as u8, Ordering::Relaxed);
        self.member_count.store(0, Ordering::Relaxed);
        self.renewed.store(0, Ordering::Relaxed);
        self.version.fetch_add(1, Ordering::Release);
        self.bootstrap(false);
    }

    /// Whether the allowance applies to `name`: the gateway is configured
    /// and `name` is one of its members. One atomic load when Off.
    pub fn applies(&self, name: Option<&[u8]>) -> bool {
        self.mode.load(Ordering::Acquire) != Mode::Off as u8
            && name
                .and_then(pack_name)
                .is_some_and(|packed| self.member_index(packed).is_some())
    }

    fn member_index(&self, packed: [u64; 2]) -> Option<usize> {
        let count = usize::from(self.member_count.load(Ordering::Relaxed)).min(MAX_MEMBERS);
        self.members[..count].iter().position(|slot| {
            slot[0].load(Ordering::Relaxed) == packed[0]
                && slot[1].load(Ordering::Relaxed) == packed[1]
        })
    }

    fn view(&self, name: &[u8], now: u64) -> Option<View> {
        let packed = pack_name(name)?;
        for _ in 0..3 {
            let before = self.version.load(Ordering::Acquire);
            if before & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            if self.mode.load(Ordering::Relaxed) == Mode::Off as u8 {
                return None;
            }
            let member = self.member_index(packed)?;
            let cidr_count = usize::from(self.cidr_count.load(Ordering::Relaxed)).min(MAX_CIDRS);
            let mut cidrs = [(0u32, 0u32); MAX_CIDRS];
            for (i, slot) in cidrs.iter_mut().enumerate().take(cidr_count) {
                *slot = (
                    self.networks[i].load(Ordering::Relaxed),
                    self.masks[i].load(Ordering::Relaxed),
                );
            }
            let mac_count = usize::from(self.mac_count.load(Ordering::Relaxed)).min(MAX_MACS);
            let mut macs = [0u64; MAX_MACS];
            for (i, slot) in macs.iter_mut().enumerate().take(mac_count) {
                *slot = self.macs[i].load(Ordering::Relaxed);
            }
            let renewed = self.renewed.load(Ordering::Acquire);
            let view = View {
                member,
                admitted: renewed != 0 && now >= renewed && now - renewed <= LEASE_NS,
                cidrs,
                cidr_count,
                own: std::array::from_fn(|i| self.own[i].load(Ordering::Relaxed)),
                mac_scoped: self.mac_scoped.load(Ordering::Relaxed) & (1 << member) != 0,
                macs,
                mac_count,
            };
            std::sync::atomic::fence(Ordering::Acquire);
            if self.version.load(Ordering::Relaxed) == before {
                return Some(view);
            }
        }
        // Torn: judged as configured and not admitted, on member 0.
        Some(View {
            member: 0,
            admitted: false,
            cidrs: [(0, u32::MAX); MAX_CIDRS],
            cidr_count: 0,
            own: [0; 3],
            mac_scoped: true,
            macs: [0; MAX_MACS],
            mac_count: 0,
        })
    }

    /// The verdict for one frame on member `name`, or `None` when the
    /// allowance does not apply (the guard then decides as before).
    pub fn verdict(
        &self,
        name: Option<&[u8]>,
        direction: Direction,
        bytes: &[u8],
        now: impl FnOnce() -> u64,
    ) -> Option<(Verdict, GuardReason)> {
        // No interface visibility or member ordering assumption: until the
        // helper verifies CLOSED, deny even NATed egress and unknown frames.
        if self.boot_closed.load(Ordering::Acquire) {
            self.count(GuardReason::NotAdmitted);
            return Some((Verdict::Drop, GuardReason::NotAdmitted));
        }
        if !self.applies(name) {
            return None;
        }
        let view = self.view(name?, now())?;
        let judged = judge(&view, direction, bytes);
        self.count(judged.1);
        Some(judged)
    }
}

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_EAPOL: u16 = 0x888e;
const ETHERTYPE_VLAN: u16 = 0x8100;

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// Ethernet framing only: members are physical Ethernet ports. The source
/// MAC and the payload after one optional 802.1Q tag.
fn ethernet(bytes: &[u8]) -> Option<([u8; 6], u16, &[u8])> {
    let source: [u8; 6] = bytes.get(6..12)?.try_into().ok()?;
    let ethertype = be16(bytes, 12)?;
    if ethertype == ETHERTYPE_VLAN {
        Some((source, be16(bytes, 16)?, bytes.get(18..)?))
    } else {
        Some((source, ethertype, bytes.get(14..)?))
    }
}

fn judge(view: &View, direction: Direction, bytes: &[u8]) -> (Verdict, GuardReason) {
    use GuardReason::*;
    use Verdict::{Allow, Drop};
    let Some((source_mac, ethertype, payload)) = ethernet(bytes) else {
        return (Drop, Malformed);
    };
    match ethertype {
        ETHERTYPE_ARP | ETHERTYPE_EAPOL => return (Allow, LinkControl),
        ETHERTYPE_IPV6 => {
            // ICMPv6 ND (133-137, hop limit 255) and MLD (130-132, 143,
            // hop limit 1) only, with no extension header.
            let nd = payload.get(6) == Some(&58)
                && matches!(
                    (payload.get(7), payload.get(40)),
                    (Some(255), Some(133..=137)) | (Some(1), Some(130..=132 | 143))
                );
            return if nd { (Allow, Nd) } else { (Drop, Ipv6) };
        }
        ETHERTYPE_IPV4 => {}
        _ => return (Drop, Other),
    }
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        return (Drop, Malformed);
    }
    let header = usize::from(payload[0] & 15) * 4;
    let total = usize::from(be16(payload, 2).unwrap_or(0));
    if header < 20 || total < header || total > payload.len() {
        return (Drop, Malformed);
    }
    let src = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
    let dst = u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let unfragmented = be16(payload, 6).unwrap_or(0) & 0x3fff == 0;
    let ports = (payload[9] == 17 && unfragmented)
        .then(|| Some((be16(payload, header)?, be16(payload, header + 2)?)))
        .flatten();
    let inbound = match direction {
        Direction::Inbound => true,
        Direction::Outbound => false,
        // An unknown direction is judged both ways: allowed only when
        // either orientation would be.
        Direction::Any => {
            let a = judge_v4(view, true, src, dst, ports, source_mac);
            let b = judge_v4(view, false, src, dst, ports, source_mac);
            return if a.0 == Allow { a } else { b };
        }
    };
    judge_v4(view, inbound, src, dst, ports, source_mac)
}

fn judge_v4(
    view: &View,
    inbound: bool,
    src: u32,
    dst: u32,
    ports: Option<(u16, u16)>,
    source_mac: [u8; 6],
) -> (Verdict, GuardReason) {
    use GuardReason::*;
    use Verdict::{Allow, Drop};
    // DHCP: a client's request in (68 -> 67), the Mac's server reply out
    // (67 -> 68).
    let dhcp = matches!(
        (inbound, ports),
        (true, Some((68, 67))) | (false, Some((67, 68)))
    );
    if dhcp {
        return (Allow, Dhcp);
    }
    let client = |address: u32| {
        !view.own.contains(&address)
            && view.cidrs[..view.cidr_count]
                .iter()
                .any(|(network, mask)| address & mask == *network)
    };
    let local = |address: u32| {
        view.own[0] == address
            || view.own[2] == address
            || address == u32::MAX
            || address >> 28 == 0xe
    };
    let (lan_side, other_side) = if inbound { (src, dst) } else { (dst, src) };
    if !client(lan_side) {
        return (Drop, NotAdmitted);
    }
    if inbound && view.mac_scoped {
        let word = {
            let mut bytes = [0u8; 8];
            bytes[..6].copy_from_slice(&source_mac);
            u64::from_le_bytes(bytes) | ((view.member as u64) << 48)
        };
        if !view.macs[..view.mac_count].contains(&word) {
            return (Drop, ClientMacRefused);
        }
    }
    if local(other_side) {
        return (Allow, Local);
    }
    if view.admitted {
        (Allow, Client)
    } else {
        (Drop, NotAdmitted)
    }
}

#[cfg(test)]
#[path = "gateway_guard_tests.rs"]
mod tests;
