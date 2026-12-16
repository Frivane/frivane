//! Production multi-flow IPv6 TUN + smoltcp relay backend.
//!
//! Unlike the controlled single-target lab in [`super::tun_smoltcp_adapter`]
//! (one `/128`, one listening port, one fixed relay target, clamped to 1–600s),
//! this is the **production** backend for the `full-wide-tun` product mode:
//!
//! - captures **any** IPv6 destination via smoltcp's any-ip transparent path
//!   (`set_any_ip(true)` + a default route through an AEGIS-owned anchor), so a
//!   single interface answers for the whole `::/0` space without enumerating
//!   `/128`s,
//! - demultiplexes **many concurrent flows**: a TCP listener pool per observed
//!   destination port and a UDP socket per port, each captured flow bridged to
//!   its OWN relay target = the original destination it was trying to reach
//!   (recovered from the smoltcp socket, not a fixed host),
//! - is **long-lived** (no time budget): it runs until the shared `stop` flag is
//!   set (SIGTERM/SIGINT) and is protected by a stall-detector watchdog that
//!   force-removes the capture if the engine thread ever wedges or dies, and by
//!   RAII rollback on every exit path. WAN exclude pins are not on the tun, so
//!   the stopping thread removes them as well. Each pin is recorded in a
//!   private per-process ledger before it is added (a ledger that cannot be
//!   written refuses the start), so a crash leaves a ledger that the next
//!   start reaps,
//! - is **fail-closed**: a relay error drops that flow; IPv6 never egresses
//!   natively. The real `::/0` default is preserved (we install `::/1` +
//!   `8000::/1`, more specific than the default but not a delete), and any IPv6
//!   relay endpoint that cannot be excluded refuses the start.
//!
//! See the archived `linux-tun-smoltcp-ipv6-relay-design.md` design baseline and the plan in
//! `full-wide-tun` for the verified smoltcp 0.12 mechanism.

#![cfg(target_os = "linux")]

use super::linux_nfqueue::{decode_packet, DecodedPacket};
use super::tcp_stream_pump::TcpStreamPump;
use super::tun_smoltcp::TunDevice;
use crate::runtime_events::RuntimeEventCode;
use crate::runtime_jsonl;
use aegis_client::packet_engine::udp_slots;
use aegis_core::RelaySettings;
use serde_json::json;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, PacketMeta, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "fleet_routes.rs"]
pub(crate) mod fleet_routes;

const TUN_MTU: usize = 1500;
/// Idle listening sockets kept armed per observed destination port so a burst of
/// concurrent connections to the same port does not get RST'd while a single
/// listener is being re-armed.
const LISTENERS_PER_PORT: usize = 4;
/// Hard cap on concurrent live flows; new flows past this are RST'd (fail-closed),
/// never leaked. smoltcp socket storage is bounded, so this also bounds memory.
const DEFAULT_MAX_FLOWS: usize = 512;
const TCP_SOCK_BUF: usize = 16 * 1024;

/// Configuration for the production TUN engine.
pub struct TunEngineConfig {
    /// AEGIS-owned TUN interface name (non-persistent; removed on teardown).
    pub ifname: String,
    /// The single IPv6 address smoltcp owns; also the gateway of the in-stack
    /// default route, which is what makes any-ip transparent accept work.
    pub anchor: Ipv6Address,
    /// Relay settings used for TCP and policy-ordered UDP relay transports.
    pub relay_settings: RelaySettings,
    /// Remote upstream for captured hypervisor-local plain DNS.
    pub dns_upstream: std::net::SocketAddr,
    /// Relay/control endpoints kept OFF the TUN (loop avoidance). IPv4 entries are
    /// unaffected by the IPv6 capture; an IPv6 entry that cannot be excluded
    /// refuses the start.
    pub relay_excludes: Vec<IpAddr>,
    /// A UDP session with no datagram for this long is reaped.
    pub idle_timeout: Duration,
    /// Max concurrent flows before new ones are RST'd (fail-closed).
    pub max_flows: usize,
    /// Relay sessions of every UDP capture in this process (`udp_slots`).
    pub udp_sessions: udp_slots::UdpSessions,
    /// If the engine heartbeat does not advance for this long, the watchdog
    /// force-removes the capture (stall detector — NOT a runtime budget).
    pub watchdog_stall: Duration,
    /// Explicit controlled startup; closed input is discarded, revoke is permanent.
    pub(crate) forward_gate: Option<super::forward_gate::ForwardGate>,
    /// F20 (experimental): when set, the TUN descriptor comes from the
    /// privileged capture owner over this fixed socket. The worker then needs
    /// no root/CAP_NET_ADMIN and never creates the device or changes routes.
    pub(crate) capture_grant_socket: Option<std::path::PathBuf>,
    /// WAN exclude pins recorded for this process. Empty in unit tests.
    pub(crate) exclude_ledger: Option<Arc<ExcludeLedger>>,
}

impl TunEngineConfig {
    pub fn new(relay_settings: RelaySettings) -> Self {
        Self {
            ifname: "aegis-tun0".to_string(),
            anchor: Ipv6Address::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 1),
            relay_settings,
            dns_upstream: aegis_core::WideIngressSettings::default().dns_relay_upstream,
            relay_excludes: Vec::new(),
            idle_timeout: Duration::from_secs(30),
            max_flows: DEFAULT_MAX_FLOWS,
            udp_sessions: udp_slots::UdpSessions::default(),
            watchdog_stall: Duration::from_secs(10),
            forward_gate: None,
            capture_grant_socket: None,
            exclude_ledger: None,
        }
    }
}

/// Stats returned when the engine stops cleanly.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TunEngineStats {
    pub tcp_flows_opened: u64,
    pub udp_sessions_opened: u64,
    pub tcp_egress_bytes: u64,
    pub udp_egress_bytes: u64,
    pub clean_teardown: bool,
}

fn run_ip(args: &[&str]) -> std::io::Result<bool> {
    Ok(Command::new("ip").args(args).status()?.success())
}

fn require_ip(args: &[&str]) -> Result<(), String> {
    if run_ip(args).unwrap_or(false) {
        Ok(())
    } else {
        Err("BLOCKED_BY_TUN_ROUTE: required capture command failed".to_owned())
    }
}

/// Routing protocol of this client's IPv6 WAN exclude pins (T7). Every add
/// and delete of a pin names it, so a delete never removes a route of the
/// same prefix, gateway and device that another owner added. One value for
/// the client, the capture owner and the purge
/// (`AEGIS_EXCLUDE_ROUTE_PROTO` in scripts/purge-installed-aegis.sh).
pub(crate) const EXCLUDE_ROUTE_PROTO: u8 = 242;
/// RTPROT_BOOT: what `ip route add` sets without `proto`, so the protocol of
/// the untagged pins earlier builds added.
const UNTAGGED_PIN_PROTO: u8 = 3;

/// `ip` arguments to add or delete one pin (`"<prefix> via <gw> dev <dev>"`),
/// always with the pin protocol.
fn pin_route_argv(verb: &str, route: &str) -> Vec<String> {
    let proto = EXCLUDE_ROUTE_PROTO.to_string();
    ["-6", "route", verb]
        .into_iter()
        .chain(route.split_whitespace())
        .chain(["proto", &proto])
        .map(str::to_owned)
        .collect()
}

/// `ip` arguments listing this client's pins to `prefix`.
fn tagged_pin_listing_argv(prefix: &str) -> Vec<String> {
    let proto = EXCLUDE_ROUTE_PROTO.to_string();
    ["-6", "route", "show", "exact", prefix, "proto", &proto]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// `ip` arguments listing untagged routes to `prefix`, as earlier builds
/// added their pins.
fn untagged_pin_listing_argv(prefix: &str) -> Vec<String> {
    let proto = UNTAGGED_PIN_PROTO.to_string();
    ["-6", "route", "show", "exact", prefix, "proto", &proto]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// The `ip` that pin code runs. The client resolves `ip` by PATH, like its
/// other route edits; the capture owner runs a pinned binary with only
/// `TOOL_PATH`, like its route plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IpTool {
    program: &'static str,
    pinned: bool,
}

impl IpTool {
    const BY_PATH: Self = Self {
        program: "ip",
        pinned: false,
    };

    /// The capture owner's `ip`: the first of its pinned candidates that
    /// exists (else the first, so that the call fails), run with only
    /// `TOOL_PATH`.
    fn owner() -> Self {
        let program = aegis_capture_privsep::IP_CANDIDATES
            .into_iter()
            .find(|path| std::path::Path::new(path).is_file())
            .unwrap_or(aegis_capture_privsep::IP_CANDIDATES[0]);
        Self {
            program,
            pinned: true,
        }
    }

    fn command(self) -> Command {
        let mut command = Command::new(self.program);
        if self.pinned {
            command
                .env_clear()
                .env("PATH", aegis_capture_privsep::TOOL_PATH);
        }
        command
    }
}

/// Delete one IPv6 exclude route (`"<prefix> via <gw> dev <dev>"`).
/// Absence is success: a crash reap and a clean stop both retry the same pin.
/// A real failure (command missing, permission) leaves the ledger in place.
fn del_ip6_route(route: &str) -> bool {
    del_ip6_route_with(IpTool::BY_PATH, route)
}

fn del_ip6_route_with(ip: IpTool, route: &str) -> bool {
    let argv = pin_route_argv("del", route);
    match ip.command().args(&argv).output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            del_failure_means_absent(&err, route, &mut |route| ip6_pin_listed(ip, route))
        }
        Err(_) => false,
    }
}

/// Whether a failed `ip -6 route del` leaves the pin absent. `listed` says
/// whether the route table still lists this client's pin to its gateway on
/// any device (None: unknown). Neither error proves absence on its own:
/// "Cannot find device" only says the device name is gone, and "No such
/// process" only says the exact tuple is gone. A renamed device keeps its
/// routes, and another interface may take the old name, so the route table
/// decides. Any other error (permission, a missing command) keeps the pin.
fn del_failure_means_absent(
    stderr: &str,
    route: &str,
    listed: &mut dyn FnMut(&str) -> Option<bool>,
) -> bool {
    let tuple_gone = stderr.contains("No such process")
        || stderr.contains("No such file or directory")
        || stderr.contains("Cannot find device");
    tuple_gone && listed(route) == Some(false)
}

/// Whether the route table still lists this client's pin to the pin's
/// gateway, on any device. None when the table cannot be read.
fn ip6_pin_listed(ip: IpTool, route: &str) -> Option<bool> {
    let mut parts = route.split_whitespace();
    let prefix = parts.next()?;
    let gateway = parts.nth(1)?;
    listing_names_gateway(ip, &tagged_pin_listing_argv(prefix), gateway)
}

/// Whether an untagged pin of an earlier build is still listed to its
/// gateway, on any device. None when the table cannot be read.
fn untagged_pin_listed(ip: IpTool, route: &str) -> Option<bool> {
    let mut parts = route.split_whitespace();
    let prefix = parts.next()?;
    let gateway = parts.nth(1)?;
    listing_names_gateway(ip, &untagged_pin_listing_argv(prefix), gateway)
}

fn listing_names_gateway(ip: IpTool, argv: &[String], gateway: &str) -> Option<bool> {
    let out = ip.command().args(argv).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(route_listing_names_gateway(
        &String::from_utf8_lossy(&out.stdout),
        gateway,
    ))
}

fn route_listing_names_gateway(listing: &str, gateway: &str) -> bool {
    listing.lines().any(|line| {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        tokens
            .windows(2)
            .any(|pair| pair[0] == "via" && pair[1] == gateway)
    })
}

/// Kernel edits for WAN exclude pins. Production runs `ip`; tests use a table.
trait WanRouteOps {
    fn add(&mut self, route: &str) -> bool;
    fn del(&mut self, route: &str) -> bool;
}

fn open_capture_device(ifname: &str) -> std::io::Result<TunDevice> {
    #[cfg(test)]
    if worker_faults::fake_device_requested() {
        return worker_faults::fake_device(ifname);
    }
    TunDevice::open(ifname)
}

/// Test-only panic injection into the actual capture worker. Armed only by
/// the environment of a dedicated child test process, never by default.
#[cfg(test)]
pub(crate) mod worker_faults {
    use super::TunDevice;
    use std::os::fd::{FromRawFd, OwnedFd};

    pub(crate) const FAULT_ENV: &str = "AEGIS_TEST_TUN_WORKER_FAULT";

    /// The child also replaces the TUN with a datagram socket pair; command
    /// edits go to the fake `ip` placed first on its PATH by the parent.
    pub(crate) fn fake_device_requested() -> bool {
        std::env::var_os(FAULT_ENV).is_some()
    }

    pub(crate) fn hit(point: &'static str) {
        if std::env::var(FAULT_ENV).as_deref() == Ok(point) {
            panic!("injected TUN worker panic at {point}");
        }
    }

    pub(crate) fn fake_device(ifname: &str) -> std::io::Result<TunDevice> {
        let mut fds = [-1; 2];
        let flags = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        if unsafe { libc::socketpair(libc::AF_UNIX, flags, 0, fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: socketpair returned two new descriptors owned here.
        let (device, peer) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // The peer stays open for the child's life, so reads see no data.
        std::mem::forget(peer);
        Ok(TunDevice::from_granted(device, ifname.to_owned()))
    }
}

/// Test route edits that always succeed and touch nothing.
#[cfg(test)]
struct RecordOnly;

#[cfg(test)]
impl WanRouteOps for RecordOnly {
    fn add(&mut self, _route: &str) -> bool {
        true
    }

    fn del(&mut self, _route: &str) -> bool {
        true
    }
}

struct IpWanRoutes;

impl WanRouteOps for IpWanRoutes {
    fn add(&mut self, route: &str) -> bool {
        let argv = pin_route_argv("add", route);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        run_ip(&argv).unwrap_or(false)
    }

    fn del(&mut self, route: &str) -> bool {
        del_ip6_route(route)
    }
}

/// Install one WAN exclude pin. `Ok(false)` means the route add failed.
/// With a ledger, the pin is recorded on disk before it exists; a ledger
/// that cannot record refuses the pin (`Err`), and the caller refuses to arm.
fn pin_wan_exclude(
    ledger: Option<&ExcludeLedger>,
    route: &str,
    ops: &mut dyn WanRouteOps,
) -> Result<bool, String> {
    // Idempotent install: these exclude pins live on the WAN device, so a prior
    // SIGKILL/hard-crash (where neither the RAII guard nor the watchdog runs)
    // leaves them behind. Delete any stale copy first so the add can't fail with
    // EEXIST — which for a v6 relay exclude is treated as fatal. The delete
    // names protocol 242: a route with this prefix, gateway and device and
    // another protocol is not ours, stays, and fails the add instead of
    // being replaced.
    ops.del(route);
    let Some(ledger) = ledger else {
        return Ok(ops.add(route));
    };
    ledger.install(route, ops).map_err(|error| {
        runtime_jsonl::emit(
            "error",
            RuntimeEventCode::WideNfqueueBackendError,
            "wide tun engine refused to arm: a WAN exclude pin could not be recorded",
            json!({
                "code": "BLOCKED_BY_EXCLUDE_LEDGER",
                "error_kind": format!("{:?}", error.kind()),
            }),
        );
        format!(
            "BLOCKED_BY_EXCLUDE_LEDGER: cannot record a WAN exclude pin before \
                 adding it ({error}); refusing to arm (fail-closed)"
        )
    })
}

/// Pin the IPv4-mapped range and every IPv6 relay endpoint onto the WAN path.
/// Installed pins are pushed to `installed` as they land.
fn install_wan_excludes(
    ledger: Option<&ExcludeLedger>,
    gw: &str,
    wandev: &str,
    v6_excludes: &[Ipv6Address],
    ops: &mut dyn WanRouteOps,
    installed: &mut Vec<String>,
) -> Result<(), String> {
    // CRITICAL loop-avoidance: the relay leg reaches an IPv4 relay (CF edge,
    // pooled origin) via an IPv4-mapped IPv6 address `::ffff:a.b.c.d` on a
    // dual-stack socket. That range lives inside `::/1`, so without this the
    // capture swallows the relay's OWN egress (live: quinn sendmsg EPERM into
    // the tun). Keep all IPv4-mapped IPv6 on the native path. (Link-local
    // fe80::/10 is already pinned by its kernel /64 route, so NDP to the gw
    // still resolves.)
    let v4mapped = format!("::ffff:0:0/96 via {gw} dev {wandev}");
    // A failed add of this range does not stop the start (unchanged); a
    // ledger that cannot record it does.
    if pin_wan_exclude(ledger, &v4mapped, ops)? {
        installed.push(v4mapped);
    }
    for v6 in v6_excludes {
        let route = format!("{v6}/128 via {gw} dev {wandev}");
        let failure = match pin_wan_exclude(ledger, &route, ops) {
            Ok(true) => {
                installed.push(route);
                continue;
            }
            Ok(false) => {
                "BLOCKED_BY_RELAY_LOOP: failed to pin IPv6 relay exclude (fail-closed)".to_string()
            }
            Err(error) => error,
        };
        // Could not pin an IPv6 relay endpoint — tearing the partial state
        // down and failing closed beats risking a relay loop.
        rollback_wan_excludes(ledger, ops, installed);
        return Err(failure);
    }
    Ok(())
}

/// Delete pins this start installed. A pin whose delete fails stays in
/// `installed` and in the ledger for the engine guard and the next start.
fn rollback_wan_excludes(
    ledger: Option<&ExcludeLedger>,
    ops: &mut dyn WanRouteOps,
    installed: &mut Vec<String>,
) {
    let mut removed = Vec::new();
    installed.retain(|route| {
        if ops.del(route) {
            removed.push(route.clone());
            false
        } else {
            true
        }
    });
    if let Some(ledger) = ledger {
        ledger.forget(&removed);
    }
}

/// Best-effort discovery of the current IPv6 default gateway + WAN device, used to
/// pin an IPv6 relay exclude back onto the real path. Returns None if there is no
/// IPv6 default route.
fn ipv6_default_gw_dev() -> Option<(String, String)> {
    let out = Command::new("ip")
        .args(["-6", "route", "show", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_default_gw_dev(&text)
}

/// Parse `default via <gw> dev <dev> ...` from `ip -6 route show default`.
fn parse_default_gw_dev(text: &str) -> Option<(String, String)> {
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut gw = None;
        let mut dev = None;
        let mut i = 0;
        while i + 1 < toks.len() {
            match toks[i] {
                "via" => gw = Some(toks[i + 1].to_string()),
                "dev" => dev = Some(toks[i + 1].to_string()),
                _ => {}
            }
            i += 1;
        }
        if let (Some(g), Some(d)) = (gw, dev) {
            return Some((g, d));
        }
    }
    None
}

/// RAII teardown: removes the AEGIS-added `::/1` + `8000::/1` capture halves, the
/// per-exclude pin routes, and the (non-persistent) TUN interface. The real
/// `::/0` default is never deleted, so dropping this restores baseline routing.
#[derive(Clone)]
struct EngineRouteGuard {
    ifname: String,
    exclude_routes: Vec<String>,
    torn_down: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    /// False under F20 privilege separation: the capture owner holds the
    /// routes and device; this worker only closes its descriptor.
    owns_capture: bool,
    ledger: Option<Arc<ExcludeLedger>>,
}

impl EngineRouteGuard {
    fn teardown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if self.torn_down.swap(true, Ordering::SeqCst) {
            return; // already done by the watchdog (or a prior drop)
        }
        if !self.owns_capture {
            // The unprivileged worker has no route authority. The owner keeps
            // the capture closed (fail-closed) until it stops, and its stop
            // removes the routes and device.
            runtime_jsonl::emit(
                "info",
                RuntimeEventCode::WideTunSmoltcpCleanupCompleted,
                "wide tun engine stopped; capture retained by the privileged owner",
                json!({
                    "ifname": self.ifname,
                    "removed": [],
                    "scope": "worker_descriptor_only",
                    "privilege_separated": true,
                }),
            );
            return;
        }
        let _ = run_ip(&["-6", "route", "del", "::/1", "dev", &self.ifname]);
        let _ = run_ip(&["-6", "route", "del", "8000::/1", "dev", &self.ifname]);
        let mut removed = Vec::new();
        for r in &self.exclude_routes {
            if del_ip6_route(r) {
                removed.push(r.clone());
            }
        }
        let excludes_gone = removed.len() == self.exclude_routes.len();
        if let Some(ledger) = &self.ledger {
            ledger.forget(&removed);
        }
        let _ = run_ip(&["link", "del", &self.ifname]);
        runtime_jsonl::emit(
            "info",
            RuntimeEventCode::WideTunSmoltcpCleanupCompleted,
            "wide tun engine cleanup completed (capture removed, real ::/0 preserved)",
            json!({
                "ifname": self.ifname,
                "removed": ["::/1", "8000::/1"],
                "excludes_removed": removed.len(),
                "excludes_delete_ok": excludes_gone,
                "scope": "aegis_owned_only",
                "real_default_preserved": true,
            }),
        );
    }
}

impl Drop for EngineRouteGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// smoltcp phy::Device that serves RX from a pre-filled injection queue (so the
/// engine can peek every frame and arm a listener BEFORE smoltcp processes it —
/// smoltcp RSTs any TCP segment with no accepting socket) and writes TX straight
/// to the TUN fd.
struct PeekTunPhy {
    fd: i32,
    mtu: usize,
    inject: VecDeque<Vec<u8>>,
}

#[path = "tun_vm_mtu.rs"]
mod vm_mtu;

#[cfg(test)]
#[path = "tun_vm_mtu_tests.rs"]
mod vm_mtu_tests;

struct TunRx {
    buf: Vec<u8>,
}
struct TunTx {
    fd: i32,
}

impl Device for PeekTunPhy {
    type RxToken<'a>
        = TunRx
    where
        Self: 'a;
    type TxToken<'a>
        = TunTx
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buf = self.inject.pop_front()?;
        Some((TunRx { buf }, TunTx { fd: self.fd }))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTx { fd: self.fd })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

impl RxToken for TunRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.buf)
    }
}

impl TxToken for TunTx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        unsafe {
            libc::write(self.fd, buf.as_ptr() as *const libc::c_void, buf.len());
        }
        r
    }
}

/// One captured TCP flow: a smoltcp socket bridged over localhost to the relay
/// tunnel carrying it to the original destination.
struct TcpFlow {
    handle: SocketHandle,
    bridge: std::net::TcpStream,
    last_active: Instant,
    pump: TcpStreamPump,
    /// The connection this flow was promoted for: its original destination
    /// and the app's endpoint.
    local: IpEndpoint,
    remote: Option<IpEndpoint>,
}

/// A MASQUE UDP reply produced off-thread, to be injected back into smoltcp on the
/// poll thread (smoltcp is single-threaded).
struct UdpReply {
    port: u16,
    src: IpEndpoint,
    orig_dst: IpAddress,
    resp: Vec<u8>,
}

/// One captured IPv6 UDP flow, keyed by (app src, original dst). Holds the send
/// side of a PERSISTENT MASQUE CONNECT-UDP session (one QUIC session per flow,
/// reused for every datagram — so multi-datagram UDP like QUIC/HTTP3 works, not
/// just single-shot DNS). Dropping it closes the channel, ending the session.
struct UdpFlow {
    outbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    last_active: Instant,
    next_open_at: Instant,
    heard: udp_slots::LastHeard,
    _session: Option<udp_slots::UdpSession>,
}

const UDP_FLOW_RECONNECT_COOLDOWN: Duration = Duration::from_secs(1);

impl UdpFlow {
    fn new(outbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>, opened_at: Instant) -> Self {
        Self {
            outbound_tx,
            last_active: opened_at,
            next_open_at: opened_at + UDP_FLOW_RECONNECT_COOLDOWN,
            heard: udp_slots::LastHeard::new(opened_at),
            _session: None,
        }
    }
}

/// Make room for one more relay session. Past the UDP share, or with the
/// table full, the flow silent longest in both directions ends. False: no
/// flow may be closed, so the new one is refused.
fn make_udp_room(
    flows: &mut HashMap<(IpEndpoint, IpEndpoint), UdpFlow>,
    sessions: &udp_slots::UdpSessions,
    max_flows: usize,
    now: Instant,
) -> bool {
    if flows.len() < max_flows && !sessions.full() {
        return true;
    }
    let silent = flows
        .iter()
        .map(|(key, flow)| (*key, flow.heard.silent(flow.last_active, now)));
    udp_slots::quietest(silent).is_some_and(|key| flows.remove(&key).is_some())
}

#[derive(Debug, PartialEq, Eq)]
enum ExistingUdpFlowSend {
    Queued,
    QueueFull,
    RetryCooldown,
    Missing(Vec<u8>),
    Closed(Vec<u8>),
}

/// Only datagrams rejected by a closed receiver may open a replacement. A
/// full live queue is ordinary UDP loss; it must not duplicate the session.
fn send_to_existing_udp_flow(
    flows: &mut HashMap<(IpEndpoint, IpEndpoint), UdpFlow>,
    key: &(IpEndpoint, IpEndpoint),
    payload: Vec<u8>,
    now: Instant,
) -> ExistingUdpFlowSend {
    let Some(flow) = flows.get_mut(key) else {
        return ExistingUdpFlowSend::Missing(payload);
    };
    match flow.outbound_tx.try_send(payload) {
        Ok(()) => {
            flow.last_active = now;
            ExistingUdpFlowSend::Queued
        }
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            flow.last_active = now;
            ExistingUdpFlowSend::QueueFull
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(payload)) => {
            if now < flow.next_open_at {
                // Continuous traffic must not extend the opening cooldown or
                // keep an ended relay alive through the idle timestamp.
                return ExistingUdpFlowSend::RetryCooldown;
            }
            flows.remove(key);
            ExistingUdpFlowSend::Closed(payload)
        }
    }
}

/// Run the production multi-flow TUN engine until `stop` is set. Blocking entry
/// point (owns its own multi-thread Tokio runtime for relay/MASQUE carries);
/// intended to run on its own thread alongside the v4 REDIRECT + UDP legs.
pub fn run_tun_engine(
    cfg: TunEngineConfig,
    stop: Arc<AtomicBool>,
    ready: crate::wide_workers::WorkerReady,
) -> Result<TunEngineStats, String> {
    let privsep = cfg.capture_grant_socket.clone();
    let privileged = unsafe { libc::geteuid() } == 0;
    #[cfg(test)]
    let privileged = privileged || worker_faults::fake_device_requested();
    if privsep.is_none() && !privileged {
        return Err("BLOCKED_BY_TUN_PRIVILEGE: full-wide-tun requires CAP_NET_ADMIN".to_string());
    }
    // Loop-avoidance preflight: an IPv6 relay endpoint we cannot pin off the TUN
    // would capture its own egress. Refuse to start (fail-closed) rather than loop.
    let v6_excludes: Vec<Ipv6Address> = cfg
        .relay_excludes
        .iter()
        .filter_map(|e| match e {
            IpAddr::V6(v6) => Some(*v6), // smoltcp Ipv6Address == std Ipv6Addr in 0.12
            IpAddr::V4(_) => None,       // IPv4 relay is unaffected by the IPv6 capture
        })
        .collect();
    // Always discover the IPv6 default gateway/dev: it pins both any literal-IPv6
    // relay endpoint AND the IPv4-mapped-IPv6 range off the TUN (see below).
    // F20: the privileged owner pins the IPv6 relay excludes; the grant must
    // name every one of them (checked below) or the start is refused.
    let gw_dev = if privsep.is_none() {
        ipv6_default_gw_dev()
    } else {
        None
    };
    if privsep.is_none() && !v6_excludes.is_empty() && gw_dev.is_none() {
        return Err(
            "BLOCKED_BY_RELAY_LOOP: IPv6 relay endpoint present but no IPv6 \
             default route to pin it off the TUN (fail-closed)"
                .to_string(),
        );
    }
    // T7: before any pin is added, protocol 242 must be this client's alone.
    if gw_dev.is_some() {
        if let Err(error) = exclude_proto_preflight() {
            runtime_jsonl::emit(
                "error",
                RuntimeEventCode::WideNfqueueBackendError,
                "wide tun engine refused to arm: the WAN exclude pin protocol is in use",
                json!({ "code": "BLOCKED_BY_EXCLUDE_PROTO_COLLISION" }),
            );
            return Err(error);
        }
    }

    runtime_jsonl::emit(
        "info",
        RuntimeEventCode::WideTunSmoltcpBackendSelected,
        "wide tun engine selected (production multi-flow IPv6 capture; fail-closed)",
        json!({
            "ifname": cfg.ifname,
            "anchor": cfg.anchor.to_string(),
            "max_flows": cfg.max_flows,
            "v6_excludes": v6_excludes.len(),
            "privilege_separated": privsep.is_some(),
        }),
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|e| format!("BLOCKED_BY_TUN_RUNTIME: {e}"))?;

    let (dev, capture_owner) = match privsep.as_deref() {
        Some(socket) => {
            let granted =
                aegis_capture_privsep::worker::request_tun_grant(socket, &cfg.ifname, &v6_excludes)
                    .map_err(|e| format!("BLOCKED_BY_CAPTURE_GRANT: {e}"))?;
            (
                TunDevice::from_granted(granted.tun, cfg.ifname.clone()),
                Some(Arc::new(granted.helper)),
            )
        }
        None => (
            open_capture_device(&cfg.ifname)
                .map_err(|e| format!("BLOCKED_BY_TUN_PRIVILEGE: {e}"))?,
            None,
        ),
    };
    let fd = dev.raw_fd();
    let torn_down = Arc::new(AtomicBool::new(false));
    let mut guard = EngineRouteGuard {
        ifname: cfg.ifname.clone(),
        exclude_routes: Vec::new(),
        torn_down: torn_down.clone(),
        stop: stop.clone(),
        owns_capture: privsep.is_none(),
        ledger: cfg.exclude_ledger.clone(),
    };
    // Keep the kernel and userspace stack in agreement. The privileged owner
    // sets its own MTU before granting a descriptor; workers only read it.
    let mtu = vm_mtu::configure(&cfg.ifname, privsep.is_some())?;
    runtime_jsonl::emit(
        "info",
        RuntimeEventCode::WideTunSmoltcpDeviceCreated,
        "wide tun engine device created",
        json!({ "ifname": dev.name, "privilege_separated": privsep.is_some() }),
    );

    #[cfg(test)]
    worker_faults::hit("before_capture");

    // --- Kernel capture (long-lived, no time budget) ---
    // F20: under privilege separation the owner already applied it.
    if privsep.is_none() {
        require_ip(&["link", "set", &cfg.ifname, "up"])?;
        let anchor_cidr = format!("{}/128", cfg.anchor);
        require_ip(&["-6", "addr", "add", &anchor_cidr, "dev", &cfg.ifname])?;

        // Pin IPv6 relay endpoints back onto the real path BEFORE the capture halves
        // (more specific wins), so the tunnel never captures its own egress.
        if let Some((gw, wandev)) = gw_dev.as_ref() {
            if let Err(error) = install_wan_excludes(
                cfg.exclude_ledger.as_deref(),
                gw,
                wandev,
                &v6_excludes,
                &mut IpWanRoutes,
                &mut guard.exclude_routes,
            ) {
                let _ = run_ip(&["link", "del", &cfg.ifname]);
                return Err(error);
            }
        }

        require_ip(&["-6", "route", "add", "::/1", "dev", &cfg.ifname])?;
        require_ip(&["-6", "route", "add", "8000::/1", "dev", &cfg.ifname])?;
        runtime_jsonl::emit(
            "info",
            RuntimeEventCode::WideTunSmoltcpRouteInstalled,
            "wide tun engine capture installed (::/1 + 8000::/1; real ::/0 preserved)",
            json!({
                "ifname": cfg.ifname,
                "excludes": guard.exclude_routes.len(),
                "default_route_touched": false,
            }),
        );
    } else {
        runtime_jsonl::emit(
            "info",
            RuntimeEventCode::WideTunSmoltcpRouteInstalled,
            "wide tun engine attached to the privileged owner's capture",
            json!({
                "ifname": cfg.ifname,
                "excludes": v6_excludes.len(),
                "default_route_touched": false,
                "privilege_separated": true,
            }),
        );
    }

    #[cfg(test)]
    worker_faults::hit("after_capture");

    // --- Stall-detector watchdog (production; NOT a runtime budget) ---
    let heartbeat = Arc::new(AtomicU64::new(0));
    let wd_stop = stop.clone();
    let wd_heartbeat = heartbeat.clone();
    let wd_stall = cfg.watchdog_stall;
    let wd_guard = guard.clone();
    let wd_owner = capture_owner.clone();
    let wd_failure = ready.failure_signal();
    let watchdog = std::thread::Builder::new()
        .name("aegis-tun-watchdog".into())
        .spawn(move || {
            let mut last_seen = wd_heartbeat.load(Ordering::SeqCst);
            let mut stalled_for = Duration::ZERO;
            let tick = Duration::from_millis(500);
            loop {
                std::thread::sleep(tick);
                if wd_stop.load(Ordering::SeqCst) {
                    return; // clean stop: the engine's RAII guard tears down
                }
                if wd_owner.as_ref().is_some_and(|owner| !owner.alive()) {
                    // F20: the owner's exit removed its capture; this granted
                    // descriptor now names a deleted device. Fail the worker so
                    // systemd restarts it against the next owner generation.
                    wd_failure.report();
                    wd_guard.teardown();
                    runtime_jsonl::emit(
                        "warn",
                        RuntimeEventCode::WideNfqueueBackendError,
                        "wide tun engine stopped: privileged capture owner exited",
                        json!({ "ifname": wd_guard.ifname, "privilege_separated": true }),
                    );
                    wd_stop.store(true, Ordering::SeqCst);
                    return;
                }
                let hb = wd_heartbeat.load(Ordering::SeqCst);
                if hb == last_seen {
                    stalled_for += tick;
                } else {
                    last_seen = hb;
                    stalled_for = Duration::ZERO;
                }
                if stalled_for >= wd_stall {
                    // Wake the client even if this engine never returns. Its
                    // persistent firewall must keep blocking through restart.
                    wd_failure.report();
                    // Engine wedged/died while stop is still false: force-remove the
                    // capture so a dead engine can never blackhole IPv6. Only REMOVE
                    // (restores real ::/0); never ADD.
                    wd_guard.teardown();
                    runtime_jsonl::emit(
                        "warn",
                        RuntimeEventCode::WideNfqueueBackendError,
                        "wide tun engine watchdog fired (engine stalled; capture removed)",
                        json!({ "ifname": wd_guard.ifname, "stalled_secs": stalled_for.as_secs() }),
                    );
                    wd_stop.store(true, Ordering::SeqCst);
                    return;
                }
            }
        })
        .map_err(|e| format!("BLOCKED_BY_TUN_WATCHDOG: {e}"))?;

    // --- smoltcp interface: any-ip transparent accept over the whole ::/0 ---
    let mut phy = PeekTunPhy {
        fd,
        mtu,
        inject: VecDeque::new(),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = 0xae61_5c10;
    let mut iface = Interface::new(config, &mut phy, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(cfg.anchor), 128));
    });
    // Default route via the OWNED anchor: routes.lookup(D) -> anchor, and
    // has_ip_addr(anchor) is true, so any-ip accepts an arbitrary destination D.
    let _ = iface.routes_mut().add_default_ipv6_route(cfg.anchor);

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_listeners: HashMap<u16, Vec<SocketHandle>> = HashMap::new();
    let mut tcp_flows: HashMap<SocketHandle, TcpFlow> = HashMap::new();
    let mut udp_ports: HashMap<u16, SocketHandle> = HashMap::new();
    let mut udp_flows: HashMap<(IpEndpoint, IpEndpoint), UdpFlow> = HashMap::new();

    let (udp_tx, udp_rx) = std::sync::mpsc::sync_channel::<UdpReply>(256);
    let settings = Arc::new(cfg.relay_settings.clone());
    let mut stats = TunEngineStats::default();
    let mut hb: u64 = 0;
    let mut last_sweep = Instant::now();
    let mut zero_delay_idle = 0u32;

    // Open the reply wake before advertising readiness. A failed pipe must
    // not look like a running capture.
    let wake = open_capture_wake()?;
    ready
        .signal()
        .map_err(|_| "BLOCKED_BY_TUN_STARTUP_CANCELLED".to_owned())?;

    // Run the engine loop, always tearing the capture down on exit (the guard
    // moves in so any return/panic-unwind rolls back).
    let loop_result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
            let _guard = &guard;
            while !stop.load(Ordering::SeqCst) {
                #[cfg(test)]
                worker_faults::hit("in_loop");
                hb = hb.wrapping_add(1);
                heartbeat.store(hb, Ordering::SeqCst);

                if cfg
                    .forward_gate
                    .as_ref()
                    .is_some_and(|gate| !gate.is_open())
                {
                    // Do not admit captured frames into smoltcp while closed.
                    // Discard a bounded batch without retaining user-space input.
                    let mut discarded = [0u8; 65_536];
                    for _ in 0..64 {
                        if unsafe { libc::read(fd, discarded.as_mut_ptr().cast(), discarded.len()) }
                            <= 0
                        {
                            break;
                        }
                    }
                    tcp_flows.clear();
                    udp_flows.clear();
                    zero_delay_idle = 0;
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                // 1. Drain the fd: learn destination ports, arm listeners, and stage
                //    the frames for smoltcp to consume from the injection queue.
                let read_bytes = drain_fd(
                    fd,
                    &mut phy.inject,
                    &mut sockets,
                    &mut tcp_listeners,
                    &mut udp_ports,
                    cfg.max_flows,
                    tcp_flows.len(),
                )?;

                // 2. Poll: smoltcp processes the staged frames (listeners already armed)
                //    and transmits replies to the fd.
                if let Some(gate) = &cfg.forward_gate {
                    let _ =
                        gate.with_open(|| iface.poll(SmolInstant::now(), &mut phy, &mut sockets));
                } else {
                    let _ = iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
                }

                // 3. Promote any listener that caught a SYN into a relayed flow.
                promote_tcp_flows(
                    &mut sockets,
                    &mut tcp_listeners,
                    &mut tcp_flows,
                    &rt,
                    &settings,
                    cfg.dns_upstream,
                    cfg.max_flows,
                    &mut stats,
                    cfg.forward_gate.as_ref(),
                );

                // 4. Pump established TCP flows (smoltcp <-> localhost bridge <-> relay).
                let pumped = if let Some(gate) = &cfg.forward_gate {
                    gate.with_open(|| pump_tcp_flows(&mut sockets, &mut tcp_flows, &mut stats))
                        .unwrap_or(0)
                } else {
                    pump_tcp_flows(&mut sockets, &mut tcp_flows, &mut stats)
                };

                // 5. Service UDP: route captured datagrams into per-flow PERSISTENT
                //    MASQUE sessions (off-thread), inject ready replies into smoltcp.
                let udp_before = stats.udp_egress_bytes + stats.udp_sessions_opened;
                service_udp(
                    &mut sockets,
                    &udp_ports,
                    &mut udp_flows,
                    &rt,
                    &settings,
                    cfg.dns_upstream,
                    &udp_tx,
                    cfg.max_flows,
                    &cfg.udp_sessions,
                    &mut stats,
                    cfg.forward_gate.as_ref(),
                    wake.1,
                );
                if let Some(gate) = &cfg.forward_gate {
                    let _ = gate.with_open(|| {
                        inject_udp_replies(&mut sockets, &udp_ports, &udp_rx, &mut stats)
                    });
                } else {
                    inject_udp_replies(&mut sockets, &udp_ports, &udp_rx, &mut stats);
                }

                // 6. Replenish listener pools and reap idle/closed state ~1Hz.
                replenish_listeners(&mut sockets, &mut tcp_listeners);
                if last_sweep.elapsed() >= Duration::from_secs(1) {
                    last_sweep = Instant::now();
                    reap(&mut udp_flows, Instant::now(), cfg.idle_timeout);
                }

                // 7. Wait. A nonblocking read of an idle TUN returns at once, and an
                //    open TCP flow used to skip the old 5ms sleep, so the thread
                //    burned a core whenever a session existed or smoltcp asked to
                //    be polled immediately with nothing to move. Block in poll
                //    instead: a new packet, a bridge byte, or a UDP reply wakes us,
                //    and the cap stays under the stall watchdog.
                let udp_after = stats.udp_egress_bytes + stats.udp_sessions_opened;
                let made_progress = read_bytes > 0 || pumped > 0 || udp_after != udp_before;
                let poll_delay = iface
                    .poll_delay(SmolInstant::now(), &sockets)
                    .map(std::time::Duration::from);
                let bridge_fds: Vec<i32> = tcp_flows
                    .values()
                    .map(|flow| flow.bridge.as_raw_fd())
                    .collect();
                idle_capture_wait(
                    fd,
                    &bridge_fds,
                    wake.0,
                    poll_delay,
                    made_progress,
                    &mut zero_delay_idle,
                )
                .map_err(|error| format!("BLOCKED_BY_TUN_WAIT: {error}"))?;
            }
            Ok(())
        }));

    // Always tear down, regardless of how the loop exited.
    guard.teardown();
    stop.store(true, Ordering::SeqCst);
    let _ = watchdog.join();
    // Stop reply tasks before the wake pipe closes, so a late poke cannot
    // land on a recycled descriptor.
    drop(rt);

    match loop_result {
        Ok(Ok(())) => {
            stats.clean_teardown = true;
            runtime_jsonl::emit(
                "info",
                RuntimeEventCode::Ipv6UdpFlowClosed,
                "wide tun engine stopped cleanly",
                json!({
                    "tcp_flows_opened": stats.tcp_flows_opened,
                    "udp_sessions_opened": stats.udp_sessions_opened,
                    "tcp_egress_bytes": stats.tcp_egress_bytes,
                    "udp_egress_bytes": stats.udp_egress_bytes,
                }),
            );
            Ok(stats)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => {
            Err("BLOCKED_BY_TUN_ENGINE: poll loop panicked (capture rolled back)".to_string())
        }
    }
}

/// How long an idle capture may sleep before the stall watchdog must still
/// see a heartbeat. The watchdog fires after 10s; this cap stays far under it.
const CAPTURE_IDLE_CAP: Duration = Duration::from_millis(50);
/// Backoff when smoltcp reports a zero delay but the iteration moved no bytes.
/// One immediate retry still happens; a livelock then waits instead of spinning.
const CAPTURE_ZERO_DELAY_BACKOFF: Duration = Duration::from_millis(2);

/// Pipe the engine thread polls so a UDP reply does not sit out the idle cap.
/// Dropped after the runtime, so a late poke cannot hit a recycled descriptor.
struct CaptureWake(i32, i32);

impl Drop for CaptureWake {
    fn drop(&mut self) {
        for fd in [self.0, self.1] {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
    }
}

fn open_capture_wake() -> Result<CaptureWake, String> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!(
            "BLOCKED_BY_TUN_WAIT: {}",
            std::io::Error::last_os_error()
        ));
    }
    let wake = CaptureWake(fds[0], fds[1]);
    for fd in [wake.0, wake.1] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
            return Err(format!(
                "BLOCKED_BY_TUN_WAIT: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(wake)
}

fn poke_capture(wake_fd: i32) {
    if wake_fd < 0 {
        return;
    }
    let byte = [1u8];
    loop {
        let wrote = unsafe { libc::write(wake_fd, byte.as_ptr().cast(), 1) };
        if wrote >= 0 {
            return;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        // EAGAIN: a previous poke is still unread, so poll is already due.
        // EPIPE/EBADF: the engine has already left the loop.
        return;
    }
}

fn drain_capture_wake(wake_fd: i32) {
    if wake_fd < 0 {
        return;
    }
    let mut buf = [0u8; 32];
    loop {
        let n = unsafe { libc::read(wake_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            continue;
        }
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
        }
        return;
    }
}

fn park_capture(
    tun_fd: i32,
    bridge_fds: &[i32],
    wake_fd: i32,
    timeout: Duration,
) -> std::io::Result<()> {
    if timeout.is_zero() {
        return Ok(());
    }
    let mut fds = Vec::with_capacity(bridge_fds.len() + 2);
    fds.push(libc::pollfd {
        fd: tun_fd,
        events: libc::POLLIN,
        revents: 0,
    });
    if wake_fd >= 0 {
        fds.push(libc::pollfd {
            fd: wake_fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    for fd in bridge_fds {
        fds.push(libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        let millis = left.as_millis().min(i32::MAX as u128) as libc::c_int;
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        // Drain after poll returns. Draining first would lose a poke that
        // arrived before this wait, and the reply would sit for another cap.
        drain_capture_wake(wake_fd);
        return Ok(());
    }
}

/// Wait out an idle capture iteration. A positive smoltcp delay is capped.
/// A zero delay is honored only when this iteration moved bytes; otherwise
/// the second consecutive idle pass backs off so a stuck timer cannot spin.
fn idle_capture_wait(
    tun_fd: i32,
    bridge_fds: &[i32],
    wake_fd: i32,
    poll_delay: Option<Duration>,
    made_progress: bool,
    zero_delay_idle: &mut u32,
) -> std::io::Result<()> {
    let timeout = match poll_delay {
        Some(delay) if delay.is_zero() && made_progress => {
            *zero_delay_idle = 0;
            return Ok(());
        }
        Some(delay) if delay.is_zero() => {
            *zero_delay_idle = zero_delay_idle.saturating_add(1);
            if *zero_delay_idle < 2 {
                return Ok(());
            }
            CAPTURE_ZERO_DELAY_BACKOFF
        }
        Some(delay) => {
            *zero_delay_idle = 0;
            delay.min(CAPTURE_IDLE_CAP)
        }
        None => {
            *zero_delay_idle = 0;
            CAPTURE_IDLE_CAP
        }
    };
    park_capture(tun_fd, bridge_fds, wake_fd, timeout)
}

/// Read all currently-available frames off the TUN fd. For each IPv6 TCP/UDP
/// frame, ensure a listener/socket exists for its destination port (so smoltcp
/// does not RST the SYN), then stage the frame for smoltcp to consume.
#[allow(clippy::too_many_arguments)]
fn drain_fd(
    fd: i32,
    inject: &mut VecDeque<Vec<u8>>,
    sockets: &mut SocketSet,
    tcp_listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    udp_ports: &mut HashMap<u16, SocketHandle>,
    max_flows: usize,
    live_flows: usize,
) -> Result<usize, String> {
    // Cap the batch so a flood cannot starve the rest of the loop.
    let mut read_bytes = 0usize;
    for _ in 0..256 {
        let mut buf = vec![0u8; TUN_MTU];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                break;
            }
            return Err("BLOCKED_BY_TUN_READ: capture descriptor failed".to_owned());
        }
        if n == 0 {
            return Err("BLOCKED_BY_TUN_READ: capture descriptor closed".to_owned());
        }
        read_bytes += n as usize;
        buf.truncate(n as usize);
        if let Ok(pkt) = decode_packet(&buf) {
            if pkt.is_ipv6() {
                let port = pkt.dst_port();
                match pkt {
                    DecodedPacket::Tcp(_) => {
                        // Only arm new listeners while there is flow headroom; at
                        // capacity smoltcp will RST the SYN (fail-closed).
                        if live_flows + tcp_flows_pending(tcp_listeners)
                            < max_flows.saturating_mul(2)
                        {
                            ensure_tcp_listeners(sockets, tcp_listeners, port);
                        }
                    }
                    DecodedPacket::Udp(_) => ensure_udp_socket(sockets, udp_ports, port),
                }
            }
        }
        inject.push_back(buf);
    }
    Ok(read_bytes)
}

fn tcp_flows_pending(tcp_listeners: &HashMap<u16, Vec<SocketHandle>>) -> usize {
    tcp_listeners.values().map(|v| v.len()).sum()
}

fn new_tcp_listener(sockets: &mut SocketSet, port: u16) -> Option<SocketHandle> {
    let sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; TCP_SOCK_BUF]),
        tcp::SocketBuffer::new(vec![0u8; TCP_SOCK_BUF]),
    );
    let handle = sockets.add(sock);
    // Port-only listen (addr = None) so the socket accepts any destination and
    // records the original (D,port) in its tuple for recovery.
    if sockets.get_mut::<tcp::Socket>(handle).listen(port).is_err() {
        sockets.remove(handle);
        return None;
    }
    Some(handle)
}

fn ensure_tcp_listeners(
    sockets: &mut SocketSet,
    tcp_listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    port: u16,
) {
    let pool = tcp_listeners.entry(port).or_default();
    while pool.len() < LISTENERS_PER_PORT {
        match new_tcp_listener(sockets, port) {
            Some(h) => pool.push(h),
            None => break,
        }
    }
}

fn ensure_udp_socket(
    sockets: &mut SocketSet,
    udp_ports: &mut HashMap<u16, SocketHandle>,
    port: u16,
) {
    if udp_ports.contains_key(&port) {
        return;
    }
    let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 65_535]);
    let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 65_535]);
    let mut sock = udp::Socket::new(rx, tx);
    if sock.bind(port).is_ok() {
        let handle = sockets.add(sock);
        udp_ports.insert(port, handle);
    }
}

/// Move any listener that caught a SYN (now active with a recorded tuple) into a
/// relayed flow, bridging it to the relay tunnel for its ORIGINAL destination.
#[allow(clippy::too_many_arguments)]
fn promote_tcp_flows(
    sockets: &mut SocketSet,
    tcp_listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    rt: &tokio::runtime::Runtime,
    settings: &Arc<RelaySettings>,
    dns_upstream: std::net::SocketAddr,
    max_flows: usize,
    stats: &mut TunEngineStats,
    gate: Option<&super::forward_gate::ForwardGate>,
) {
    promote_tcp_flows_with(
        sockets,
        tcp_listeners,
        tcp_flows,
        max_flows,
        stats,
        gate,
        &mut |orig_dst| open_relay_bridge(rt, settings, orig_dst, gate, dns_upstream),
    );
}

/// `promote_tcp_flows`, with `open_bridge` opening the relay bridge of a
/// promoted connection to its original destination.
fn promote_tcp_flows_with(
    sockets: &mut SocketSet,
    tcp_listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    max_flows: usize,
    stats: &mut TunEngineStats,
    gate: Option<&super::forward_gate::ForwardGate>,
    open_bridge: &mut dyn FnMut(IpEndpoint) -> Result<std::net::TcpStream, String>,
) {
    if gate.is_some_and(|gate| !gate.is_open()) {
        return;
    }
    // Promote the instant a listener leaves Listen — i.e. it caught a SYN and now
    // has a recorded (orig_dst, src) tuple, even if still mid-handshake
    // (SynReceived). Waiting for may_send()/Established would race
    // replenish_listeners, which evicts non-Listen sockets from the pool and would
    // orphan the connection (established + ACKing but never relayed).
    //
    // A RST in SYN-RECEIVED (an app that gave up its connect before the
    // SYN-ACK arrived, such as a happy-eyeballs loser) returns a smoltcp 0.12
    // socket to LISTEN with its tuple cleared, where it accepts the port's
    // next SYN for ANY destination. Such a socket no longer carries the
    // connection its flow was promoted for: end that flow (dropping its
    // bridge ends its relay work) and return the socket to its port's
    // listeners, so a connection it has accepted since is promoted below, to
    // its own destination. Left in the flow, it would carry that next
    // connection's bytes to the abandoned destination and its replies back,
    // and a socket back in LISTEN is never removed (TcpStreamPump::removable).
    let reverted: Vec<SocketHandle> = tcp_flows
        .values()
        .filter(|flow| {
            let s = sockets.get::<tcp::Socket>(flow.handle);
            match s.state() {
                tcp::State::Listen => true,
                tcp::State::Closed | tcp::State::TimeWait => false,
                _ => s.local_endpoint() != Some(flow.local) || s.remote_endpoint() != flow.remote,
            }
        })
        .map(|flow| flow.handle)
        .collect();
    for handle in reverted {
        if let Some(flow) = tcp_flows.remove(&handle) {
            tcp_listeners
                .entry(flow.local.port)
                .or_default()
                .push(handle);
        }
    }
    let mut promoted: Vec<(u16, SocketHandle)> = Vec::new();
    for (port, pool) in tcp_listeners.iter() {
        for &handle in pool.iter() {
            let s = sockets.get_mut::<tcp::Socket>(handle);
            if !matches!(s.state(), tcp::State::Listen | tcp::State::Closed)
                && s.local_endpoint().is_some()
            {
                promoted.push((*port, handle));
            }
        }
    }
    for (port, handle) in promoted {
        // Remove from the listener pool (it is now a flow socket).
        if let Some(pool) = tcp_listeners.get_mut(&port) {
            pool.retain(|&h| h != handle);
        }
        if tcp_flows.len() >= max_flows {
            // At capacity: abort (RST) rather than leak. Fail-closed.
            sockets.get_mut::<tcp::Socket>(handle).abort();
            sockets.remove(handle);
            continue;
        }
        let (orig_dst, src) = {
            let s = sockets.get_mut::<tcp::Socket>(handle);
            (s.local_endpoint(), s.remote_endpoint())
        };
        let Some(orig_dst) = orig_dst else {
            sockets.remove(handle);
            continue;
        };
        match open_bridge(orig_dst) {
            Ok(bridge) => {
                stats.tcp_flows_opened += 1;
                runtime_jsonl::emit(
                    "info",
                    RuntimeEventCode::WideTunSmoltcpTcpFlowEstablished,
                    "wide tun engine tcp flow established (multi-target)",
                    json!({
                        "orig_dst": orig_dst.to_string(),
                        "src": src.map(|e| e.to_string()).unwrap_or_default(),
                    }),
                );
                tcp_flows.insert(
                    handle,
                    TcpFlow {
                        handle,
                        bridge,
                        last_active: Instant::now(),
                        pump: TcpStreamPump::default(),
                        local: orig_dst,
                        remote: src,
                    },
                );
            }
            Err(e) => {
                // Relay bridge could not be opened: drop the flow (fail-closed).
                runtime_jsonl::emit(
                    "warn",
                    RuntimeEventCode::WideNfqueueBackendError,
                    "wide tun engine tcp relay bridge failed (fail-closed)",
                    json!({ "orig_dst": orig_dst.to_string(), "error": e }),
                );
                sockets.get_mut::<tcp::Socket>(handle).abort();
                sockets.remove(handle);
            }
        }
    }
}

/// Register the nonblocking listener before returning a bridge or spawning work.
/// Registration errors must reach the flow owner, rather than panic in a
/// detached relay task after that owner has already reported an open bridge.
fn open_localhost_bridge(
    rt: &tokio::runtime::Runtime,
) -> Result<(std::net::TcpStream, tokio::net::TcpListener), String> {
    let listener =
        std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("bind {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("listener nonblocking {e}"))?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    let listener = {
        let _entered = rt.enter();
        tokio::net::TcpListener::from_std(listener).map_err(|e| format!("register listener {e}"))?
    };
    let bridge = std::net::TcpStream::connect(address).map_err(|e| format!("connect {e}"))?;
    bridge.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok((bridge, listener))
}

/// Open a localhost bridge and spawn the relay tunnel carrying it to `orig_dst`.
fn open_relay_bridge(
    rt: &tokio::runtime::Runtime,
    settings: &Arc<RelaySettings>,
    orig_dst: IpEndpoint,
    gate: Option<&super::forward_gate::ForwardGate>,
    dns_upstream: std::net::SocketAddr,
) -> Result<std::net::TcpStream, String> {
    let (bridge, listener) = open_localhost_bridge(rt)?;
    let settings = settings.clone();
    let (host, port) = aegis_client::vm_runtime::dns::relay_target(
        orig_dst.addr.to_string(),
        orig_dst.port,
        dns_upstream,
    );
    let gate = gate.cloned();
    rt.spawn(async move {
        let _ = super::forward_gate::run_optional(gate.as_ref(), async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ =
                    crate::relay::run_relay_tunnel(stream, &settings, host, port, None, None, None)
                        .await;
            }
        })
        .await;
    });
    Ok(bridge)
}

/// Pump bytes between each smoltcp TCP socket and its localhost relay bridge.
fn pump_tcp_flows(
    sockets: &mut SocketSet,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    stats: &mut TunEngineStats,
) -> usize {
    let mut closed: Vec<SocketHandle> = Vec::new();
    let mut moved = 0usize;
    for flow in tcp_flows.values_mut() {
        let s = sockets.get_mut::<tcp::Socket>(flow.handle);
        // A previous poll delivered the final ACK/RST. Do not remove a newly
        // closed socket before smoltcp can drain queued response bytes and FIN.
        if TcpStreamPump::removable(s) {
            closed.push(flow.handle);
            continue;
        }
        match flow.pump.pump(s, &mut flow.bridge) {
            Ok(progress) => {
                stats.tcp_egress_bytes += progress.to_client as u64;
                moved += progress.to_client + progress.to_relay;
                if progress.to_client > 0 || progress.to_relay > 0 {
                    flow.last_active = Instant::now();
                }
                if progress.shutdown_relay_write
                    && flow.bridge.shutdown(std::net::Shutdown::Write).is_err()
                {
                    s.abort();
                }
            }
            // Leave the aborted socket until the next interface poll emits RST.
            Err(_) => s.abort(),
        }
    }
    for h in closed {
        if let Some(_flow) = tcp_flows.remove(&h) {
            let s = sockets.get_mut::<tcp::Socket>(h);
            s.close();
            sockets.remove(h);
        }
    }
    moved
}

/// Capture UDP datagrams and route each into a PERSISTENT per-flow MASQUE
/// CONNECT-UDP session (one QUIC session per `(src, dst)`, reused for every
/// datagram — so multi-datagram UDP like QUIC/HTTP3 works, not only single-shot
/// DNS). New flows lazily spawn the session; responses return over `udp_tx`.
#[allow(clippy::too_many_arguments)]
fn service_udp(
    sockets: &mut SocketSet,
    udp_ports: &HashMap<u16, SocketHandle>,
    udp_flows: &mut HashMap<(IpEndpoint, IpEndpoint), UdpFlow>,
    rt: &tokio::runtime::Runtime,
    settings: &Arc<RelaySettings>,
    dns_upstream: std::net::SocketAddr,
    udp_tx: &std::sync::mpsc::SyncSender<UdpReply>,
    max_flows: usize,
    sessions: &udp_slots::UdpSessions,
    stats: &mut TunEngineStats,
    gate: Option<&super::forward_gate::ForwardGate>,
    wake_fd: i32,
) {
    if gate.is_some_and(|gate| !gate.is_open()) {
        return;
    }
    for (&port, &handle) in udp_ports.iter() {
        loop {
            if gate.is_some_and(|gate| !gate.is_open()) {
                return;
            }
            let captured = {
                let s = sockets.get_mut::<udp::Socket>(handle);
                if !s.can_recv() {
                    break;
                }
                match s.recv() {
                    Ok((data, meta)) => Some((data.to_vec(), meta.endpoint, meta.local_address)),
                    Err(_) => None,
                }
            };
            let Some((payload, src, local)) = captured else {
                break;
            };
            // The carry target is the ORIGINAL destination the datagram was sent
            // to, recovered from smoltcp metadata — NOT a fixed host.
            let Some(orig_dst_ip) = local else {
                continue; // no original destination -> cannot carry, drop
            };
            let key = (src, IpEndpoint::new(orig_dst_ip, port));
            let payload =
                match send_to_existing_udp_flow(udp_flows, &key, payload, Instant::now()) {
                    ExistingUdpFlowSend::Queued
                    | ExistingUdpFlowSend::QueueFull
                    | ExistingUdpFlowSend::RetryCooldown => continue,
                    ExistingUdpFlowSend::Missing(payload)
                    | ExistingUdpFlowSend::Closed(payload) => payload,
                };
            // New flow: with no room -> drop (fail-closed), never native.
            let now = Instant::now();
            if !make_udp_room(udp_flows, sessions, max_flows, now) {
                continue;
            }
            // Spawn ONE persistent MASQUE CONNECT-UDP session for this flow. A
            // forwarder tags each response with this flow's (src, dst) and hands it
            // to the poll loop for smoltcp injection.
            let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<crate::socks5::UdpPacket>(256);
            let reply_tx = udp_tx.clone();
            let reply_gate = gate.cloned();
            let packet_gate = reply_gate.clone();
            let heard = udp_slots::LastHeard::new(now);
            let reply_heard = heard.clone();
            // async move copies the i32 descriptor into each reply task.
            rt.spawn(async move {
                let _ = super::forward_gate::run_optional(reply_gate.as_ref(), async move {
                    while let Some(pkt) = in_rx.recv().await {
                        if packet_gate.as_ref().is_some_and(|gate| !gate.is_open()) {
                            break;
                        }
                        reply_heard.heard(Instant::now());
                        match reply_tx.try_send(UdpReply {
                            port,
                            src,
                            orig_dst: orig_dst_ip,
                            resp: pkt.payload,
                        }) {
                            Ok(()) | Err(std::sync::mpsc::TrySendError::Full(_)) => {
                                poke_capture(wake_fd);
                            }
                            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
                        }
                    }
                })
                .await;
            });
            let settings = settings.clone();
            let (host, relay_port) = aegis_client::vm_runtime::dns::relay_target(
                orig_dst_ip.to_string(),
                port,
                dns_upstream,
            );
            let relay_gate = gate.cloned();
            rt.spawn(async move {
                let _ = super::forward_gate::run_optional(relay_gate.as_ref(), async move {
                    // Fail-closed: a failed/ended session just stops; no native egress.
                    let _ = crate::relay::run_relay_udp_flow(
                        &settings, &host, relay_port, out_rx, in_tx,
                    )
                    .await;
                })
                .await;
            });
            let _ = out_tx.try_send(payload);
            let flow = UdpFlow {
                heard,
                _session: Some(sessions.open()),
                ..UdpFlow::new(out_tx, now)
            };
            udp_flows.insert(key, flow);
            stats.udp_sessions_opened += 1;
            runtime_jsonl::emit(
                "info",
                RuntimeEventCode::Ipv6UdpSessionCreated,
                "wide tun engine ipv6 udp flow session created (persistent policy-ordered relay)",
                json!({ "src": src.to_string(), "orig_dst": format!("[{orig_dst_ip}]:{port}") }),
            );
        }
    }
}

/// Inject any ready MASQUE replies back into smoltcp, sourced from the original
/// destination so the application accepts them.
fn inject_udp_replies(
    sockets: &mut SocketSet,
    udp_ports: &HashMap<u16, SocketHandle>,
    udp_rx: &std::sync::mpsc::Receiver<UdpReply>,
    stats: &mut TunEngineStats,
) {
    while let Ok(reply) = udp_rx.try_recv() {
        let Some(&handle) = udp_ports.get(&reply.port) else {
            continue;
        };
        let s = sockets.get_mut::<udp::Socket>(handle);
        let meta = udp::UdpMetadata {
            endpoint: reply.src,
            local_address: Some(reply.orig_dst),
            meta: PacketMeta::default(),
        };
        if s.send_slice(&reply.resp, meta).is_ok() {
            stats.udp_egress_bytes += reply.resp.len() as u64;
            runtime_jsonl::emit(
                "info",
                RuntimeEventCode::Ipv6UdpResponseDelivered,
                "wide tun engine ipv6 udp response delivered (bidirectional)",
                json!({ "src": reply.src.to_string(), "response_len": reply.resp.len() }),
            );
        }
    }
}

/// Top up each port's listener pool so re-armed listeners are ready for the next
/// connection to that port.
fn replenish_listeners(
    sockets: &mut SocketSet,
    tcp_listeners: &mut HashMap<u16, Vec<SocketHandle>>,
) {
    let ports: Vec<u16> = tcp_listeners.keys().copied().collect();
    for port in ports {
        // Drop any listener that died (e.g. was reset) before topping up.
        if let Some(pool) = tcp_listeners.get_mut(&port) {
            pool.retain(|&h| {
                matches!(
                    sockets.get_mut::<tcp::Socket>(h).state(),
                    tcp::State::Listen
                )
            });
        }
        ensure_tcp_listeners(sockets, tcp_listeners, port);
    }
}

/// Reap idle or ended UDP flows after their opening cooldown. Dropping a `UdpFlow`
/// drops its `outbound_tx`, which closes the session's `outbound_rx` and ends the
/// persistent MASQUE QUIC session cleanly.
fn reap(
    udp_flows: &mut HashMap<(IpEndpoint, IpEndpoint), UdpFlow>,
    now: Instant,
    idle_timeout: Duration,
) {
    udp_flows.retain(|_, flow| {
        if flow.outbound_tx.is_closed() {
            now < flow.next_open_at
        } else {
            now.duration_since(flow.last_active) < idle_timeout
        }
    });
}

/// Private ledgers of WAN exclude pins, one file per client process
/// (`ipv6-exclude-routes.<pid>`). The tun device takes the capture halves
/// with it when the process dies; these pins sit on the WAN device and would
/// otherwise stay after SIGTERM or a crash. A pin is recorded durably before
/// it is added, so every pin in the kernel is in a ledger the next start can
/// read. `ipv6-exclude-routes` without a pid is the layout of earlier builds;
/// the next start still reaps it.
const EXCLUDE_LEDGER_DIR: &str = "/run/aegis-client";
const EXCLUDE_LEDGER_STEM: &str = "ipv6-exclude-routes";
/// How long the stopping thread waits for the engine guard to clear the
/// ledger before deleting any pins that are still recorded.
const EXCLUDE_DISARM_WAIT: Duration = Duration::from_millis(250);

struct LedgerState {
    routes: Vec<String>,
    /// A ledger file of this process may exist.
    on_disk: bool,
}

/// A step of the ledger write. Tests make one of them fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LedgerStep {
    Open,
    Write,
    SyncFile,
    Rename,
    SyncDir,
}

pub(crate) struct ExcludeLedger {
    state: std::sync::Mutex<LedgerState>,
    path: std::path::PathBuf,
    owner: LedgerOwner,
    persist: bool,
    fail_at: Option<LedgerStep>,
}

impl ExcludeLedger {
    fn production() -> Self {
        Self::at(
            std::path::Path::new(EXCLUDE_LEDGER_DIR),
            LedgerOwner::current(),
            None,
        )
    }

    fn at(dir: &std::path::Path, owner: LedgerOwner, fail_at: Option<LedgerStep>) -> Self {
        Self {
            state: std::sync::Mutex::new(LedgerState {
                routes: Vec::new(),
                on_disk: false,
            }),
            path: ledger_path_for(dir, owner.pid),
            owner,
            persist: true,
            fail_at,
        }
    }

    #[cfg(test)]
    fn in_dir(dir: &std::path::Path, pid: u32, fail_at: Option<LedgerStep>) -> Self {
        Self::at(dir, LedgerOwner::pid_only(pid), fail_at)
    }

    #[cfg(test)]
    fn memory_only() -> Self {
        Self {
            state: std::sync::Mutex::new(LedgerState {
                routes: Vec::new(),
                on_disk: false,
            }),
            path: std::path::PathBuf::new(),
            owner: LedgerOwner::pid_only(0),
            persist: false,
            fail_at: None,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Record `route`, then add it. The record is on disk (temp file, fsync,
    /// rename, directory fsync) before `add` runs; if it cannot be written the
    /// route is not added. A failed add drops the record again. The lock is
    /// held throughout, so a stop that snapshots the ledger never sees a
    /// recorded pin whose add is still in flight.
    fn install(&self, route: &str, ops: &mut dyn WanRouteOps) -> std::io::Result<bool> {
        if parse_owned_exclude_route(route).is_none() {
            return Err(std::io::Error::other("not an owned WAN exclude pin"));
        }
        let mut state = self.lock();
        if self.persist && !state.on_disk {
            self.adopt_locked(&mut state)?;
        }
        let recorded_before = state.routes.iter().any(|have| have == route);
        if !recorded_before {
            state.routes.push(route.to_string());
            if let Err(error) = self.persist_locked(&mut state) {
                state.routes.retain(|have| have != route);
                return Err(error);
            }
        }
        if ops.add(route) {
            return Ok(true);
        }
        // The add failed, but the kernel may hold the route anyway. Drop a
        // record made here only once a delete confirms the route is absent;
        // a record made before this call stays.
        if !recorded_before && ops.del(route) {
            state.routes.retain(|have| have != route);
            // A failed rewrite keeps a record of a route that is not there;
            // the next start treats an absent route as already removed.
            let _ = self.persist_locked(&mut state);
        }
        Ok(false)
    }

    /// A file at this path before this ledger's first write was left by an
    /// earlier process with the same pid. Its pins stay recorded: this
    /// process now removes them. A file that is not private refuses the pin.
    fn adopt_locked(&self, state: &mut LedgerState) -> std::io::Result<()> {
        match self.path.symlink_metadata() {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        let Some((text, _)) = read_private_ledger_identity(&self.path) else {
            return Err(std::io::Error::other(
                "a ledger left at this pid's path is not private",
            ));
        };
        if ledger_schema(&text) != LedgerSchema::Tagged {
            return Err(std::io::Error::other(
                "a ledger of an earlier build at this pid's path still records pins",
            ));
        }
        for route in plan_orphan_reap(&text, false).delete {
            if !state.routes.contains(&route) {
                state.routes.push(route);
            }
        }
        state.on_disk = true;
        Ok(())
    }

    /// Record every route before any of them is added (the capture owner
    /// adds them afterwards, from its route plan). A route not of the owned
    /// pin shape, or a write that fails, records nothing.
    fn record_all(&self, routes: &[String]) -> std::io::Result<()> {
        if routes
            .iter()
            .any(|route| parse_owned_exclude_route(route).is_none())
        {
            return Err(std::io::Error::other("not an owned WAN exclude pin"));
        }
        let mut state = self.lock();
        if self.persist && !state.on_disk {
            self.adopt_locked(&mut state)?;
        }
        let before = state.routes.clone();
        for route in routes {
            if !state.routes.contains(route) {
                state.routes.push(route.clone());
            }
        }
        if let Err(error) = self.persist_locked(&mut state) {
            state.routes = before;
            return Err(error);
        }
        Ok(())
    }

    /// Test shim for the stop tests: record without a kernel edit.
    #[cfg(test)]
    fn record(&self, route: &str) {
        if parse_owned_exclude_route(route).is_some() {
            self.install(route, &mut RecordOnly)
                .expect("test ledger records");
        }
    }

    fn snapshot(&self) -> Vec<String> {
        self.lock().routes.clone()
    }

    fn still_armed(&self) -> bool {
        !self.lock().routes.is_empty()
    }

    /// Drop the records of pins that are gone from the kernel. Records of
    /// other pins stay on disk.
    fn forget(&self, removed: &[String]) {
        let mut state = self.lock();
        state
            .routes
            .retain(|have| !removed.iter().any(|gone| gone == have));
        // On failure the older file stays: a superset of what is installed.
        let _ = self.persist_locked(&mut state);
    }

    /// Bring this process's ledger file in line with `state.routes`. Called
    /// with the lock held.
    fn persist_locked(&self, state: &mut LedgerState) -> std::io::Result<()> {
        if !self.persist {
            return Ok(());
        }
        if state.routes.is_empty() {
            if state.on_disk {
                match std::fs::remove_file(&self.path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                state.on_disk = false;
            }
            return Ok(());
        }
        // A rename can land even when a later step fails.
        state.on_disk = true;
        write_ledger_file_failing_at(&self.path, &self.owner, &state.routes, self.fail_at)
    }
}

/// Lives on the client thread that is about to exit. `WideWorkers` only sets
/// the engine stop flag; this drop removes WAN pins on this thread if the
/// engine guard has not already done so.
pub(crate) struct Ipv6ExcludeOwner {
    ledger: Arc<ExcludeLedger>,
}

impl Ipv6ExcludeOwner {
    pub(crate) fn new() -> Self {
        Self {
            ledger: Arc::new(ExcludeLedger::production()),
        }
    }

    pub(crate) fn ledger(&self) -> Arc<ExcludeLedger> {
        Arc::clone(&self.ledger)
    }
}

impl Drop for Ipv6ExcludeOwner {
    fn drop(&mut self) {
        let deadline = Instant::now() + EXCLUDE_DISARM_WAIT;
        while Instant::now() < deadline && self.ledger.still_armed() {
            std::thread::sleep(Duration::from_millis(10));
        }
        disarm_wan_excludes(&self.ledger, &mut |route| del_ip6_route(route));
    }
}

/// Delete the recorded pins on the stopping thread. Only pins it deleted
/// leave the ledger; a pin recorded after the snapshot stays recorded.
fn disarm_wan_excludes(ledger: &ExcludeLedger, delete: &mut dyn FnMut(&str) -> bool) {
    let installed = ledger.snapshot();
    let mut removed = Vec::new();
    for route in routes_removed_on_client_stop(&installed) {
        if delete(&route) {
            removed.push(route);
        }
    }
    ledger.forget(&removed);
}

/// Owned exclude pins the stopping thread deletes. The real default and the
/// tun capture halves are not pins, so they are never in this set.
fn routes_removed_on_client_stop(installed: &[String]) -> Vec<String> {
    installed
        .iter()
        .filter(|line| parse_owned_exclude_route(line).is_some())
        .cloned()
        .collect()
}

struct ExcludeReapPlan {
    delete: Vec<String>,
    skipped_live_owner: bool,
}

/// Lines from a crash ledger. A live owner stays armed. A missing pid, the
/// real default, and the capture halves are not deleted.
fn plan_orphan_reap(text: &str, owner_alive: bool) -> ExcludeReapPlan {
    if ledger_pid(text).is_none() {
        return ExcludeReapPlan {
            delete: Vec::new(),
            skipped_live_owner: false,
        };
    }
    if owner_alive {
        return ExcludeReapPlan {
            delete: Vec::new(),
            skipped_live_owner: true,
        };
    }
    let mut delete = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some(route) = line.strip_prefix("route ") else {
            continue;
        };
        if parse_owned_exclude_route(route).is_some() {
            delete.push(route.to_string());
        }
    }
    ExcludeReapPlan {
        delete,
        skipped_live_owner: false,
    }
}

/// Who wrote a ledger: its `pid`, `boot` and `start` lines.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LedgerOwner {
    pid: u32,
    boot: Option<String>,
    start: Option<u64>,
}

impl LedgerOwner {
    /// This process: pid, boot id and start time (field 22 of its stat).
    /// A field that cannot be read is left out; liveness then falls back to
    /// the pid.
    fn current() -> Self {
        let pid = std::process::id();
        Self {
            pid,
            boot: current_boot_id(),
            start: proc_start_time(pid).ok(),
        }
    }

    #[cfg(test)]
    fn pid_only(pid: u32) -> Self {
        Self {
            pid,
            boot: None,
            start: None,
        }
    }
}

/// How a ledger's pins were added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LedgerSchema {
    /// `proto 242`: tagged pins, deleted with the same tag.
    Tagged,
    /// No `proto` line: untagged pins of an earlier build. They are never
    /// deleted automatically; a matching prefix, gateway and device does not
    /// show that nobody replaced the route after the crash.
    Untagged,
    /// Another `proto` value: not this client's scheme, left alone.
    Unknown,
}

fn ledger_schema(text: &str) -> LedgerSchema {
    let mut protos = text
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("proto "));
    match (protos.next(), protos.next()) {
        (None, _) => LedgerSchema::Untagged,
        (Some(proto), None) if proto.parse::<u8>().ok() == Some(EXCLUDE_ROUTE_PROTO) => {
            LedgerSchema::Tagged
        }
        _ => LedgerSchema::Unknown,
    }
}

fn ledger_owner(text: &str) -> Option<LedgerOwner> {
    let pid = ledger_pid(text)?;
    let mut boot = None;
    let mut start = None;
    for line in text.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("boot ") {
            boot = is_boot_id(value).then(|| value.to_string());
        } else if let Some(value) = line.strip_prefix("start ") {
            start = value.parse::<u64>().ok();
        }
    }
    Some(LedgerOwner { pid, boot, start })
}

fn is_boot_id(value: &str) -> bool {
    value.len() == 36 && value.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn current_boot_id() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let id = text.trim();
    is_boot_id(id).then(|| id.to_string())
}

/// Start time of `pid` in clock ticks after boot (field 22 of its stat).
fn proc_start_time(pid: u32) -> std::io::Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_proc_start_time(&stat)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "unreadable stat line"))
}

/// The command name in field 2 may hold spaces and parentheses, so fields
/// are counted after its last `)`: field 3 is the first one there.
fn parse_proc_start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn ledger_pid(text: &str) -> Option<u32> {
    let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    let pid = line.strip_prefix("pid ")?.parse::<u32>().ok()?;
    (pid > 0).then_some(pid)
}

fn parse_owned_exclude_route(line: &str) -> Option<()> {
    let mut parts = line.split_whitespace();
    let prefix = parts.next()?;
    if parts.next() != Some("via") {
        return None;
    }
    let gateway = parts.next()?;
    if parts.next() != Some("dev") {
        return None;
    }
    let device = parts.next()?;
    if parts.next().is_some()
        || !is_exclude_prefix(prefix)
        || !is_route_token(gateway)
        || !is_ifname(device)
    {
        return None;
    }
    Some(())
}

fn is_exclude_prefix(prefix: &str) -> bool {
    if prefix == "::ffff:0:0/96" {
        return true;
    }
    let Some((addr, len)) = prefix.rsplit_once('/') else {
        return false;
    };
    len == "128" && addr.parse::<std::net::Ipv6Addr>().is_ok()
}

fn is_route_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && !token.contains('/')
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '%' | '-'))
}

fn is_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
}

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

fn ensure_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if dir.symlink_metadata().is_err() {
        match std::fs::create_dir(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let meta = dir.symlink_metadata()?;
    if !meta.file_type().is_dir() {
        return Err(std::io::Error::other(
            "exclude ledger directory is not a directory",
        ));
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::other(
            "exclude ledger directory has the wrong owner",
        ));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(std::io::Error::other(
            "exclude ledger directory is group or world writable",
        ));
    }
    if mode != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
fn write_ledger_file(path: &std::path::Path, pid: u32, routes: &[String]) -> std::io::Result<()> {
    write_ledger_file_failing_at(path, &LedgerOwner::pid_only(pid), routes, None)
}

/// fsync matters only where /run is not tmpfs (on tmpfs it does nothing).
/// Against SIGKILL the order is what counts: the rename makes the record
/// visible before the route add starts.
fn write_ledger_file_failing_at(
    path: &std::path::Path,
    owner: &LedgerOwner,
    routes: &[String],
    fail_at: Option<LedgerStep>,
) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("exclude ledger path has no parent"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| std::io::Error::other("exclude ledger path has no file name"))?;
    ensure_private_dir(dir)?;
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut body = format!("pid {}\n", owner.pid);
    if let Some(boot) = &owner.boot {
        body.push_str(&format!("boot {boot}\n"));
    }
    if let Some(start) = owner.start {
        body.push_str(&format!("start {start}\n"));
    }
    body.push_str(&format!("proto {EXCLUDE_ROUTE_PROTO}\n"));
    for route in routes {
        if parse_owned_exclude_route(route).is_none() {
            continue;
        }
        body.push_str("route ");
        body.push_str(route);
        body.push('\n');
    }
    if let Err(error) = replace_ledger_file(&tmp, path, &body, fail_at) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    ledger_fault(fail_at, LedgerStep::SyncDir)?;
    sync_dir(dir)
}

/// Write `body` to `tmp`, fsync it and rename it over `path`.
fn replace_ledger_file(
    tmp: &std::path::Path,
    path: &std::path::Path,
    body: &str,
    fail_at: Option<LedgerStep>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    ledger_fault(fail_at, LedgerStep::Open)?;
    let mut options = std::fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(tmp)?;
    ledger_fault(fail_at, LedgerStep::Write)?;
    file.write_all(body.as_bytes())?;
    ledger_fault(fail_at, LedgerStep::SyncFile)?;
    file.sync_all()?;
    drop(file);
    ledger_fault(fail_at, LedgerStep::Rename)?;
    std::fs::rename(tmp, path)
}

/// The seam tests use to fail one step of the ledger write.
fn ledger_fault(fail_at: Option<LedgerStep>, at: LedgerStep) -> std::io::Result<()> {
    if fail_at == Some(at) {
        return Err(std::io::Error::other(format!(
            "injected exclude ledger failure at {at:?}"
        )));
    }
    Ok(())
}

fn sync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    options.open(dir)?.sync_all()
}

fn ledger_path_for(dir: &std::path::Path, pid: u32) -> std::path::PathBuf {
    dir.join(format!("{EXCLUDE_LEDGER_STEM}.{pid}"))
}

/// `Some(Some(pid))` for `ipv6-exclude-routes.<pid>`, `Some(None)` for the
/// single file of earlier builds, `None` for anything else.
fn ledger_name_pid(name: &str) -> Option<Option<u32>> {
    let rest = name.strip_prefix(EXCLUDE_LEDGER_STEM)?;
    if rest.is_empty() {
        return Some(None);
    }
    let digits = rest.strip_prefix('.')?;
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pid = digits.parse::<u32>().ok().filter(|pid| *pid > 0)?;
    Some(Some(pid))
}

/// Owned by this euid and not writable by group or others. Nothing is created.
fn dir_is_private(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = dir.symlink_metadata() else {
        return false;
    };
    meta.file_type().is_dir()
        && meta.uid() == unsafe { libc::geteuid() }
        && meta.mode() & 0o022 == 0
}

fn file_identity(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = path.symlink_metadata().ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(test)]
fn read_private_ledger(path: &std::path::Path) -> Option<String> {
    read_private_ledger_identity(path).map(|(text, _)| text)
}

/// The text of a private ledger file and the (dev, inode) it was read from.
fn read_private_ledger_identity(path: &std::path::Path) -> Option<(String, (u64, u64))> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut options = std::fs::OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    if meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } || meta.nlink() != 1 {
        return None;
    }
    let identity = (meta.dev(), meta.ino());
    let mut buf = String::new();
    file.take(65_536).read_to_string(&mut buf).ok()?;
    Some((buf, identity))
}

/// Kernel access of the crash reap. Production runs `ip`; tests use a table.
trait PinReapOps {
    /// Delete one tagged pin. Absence is success.
    fn delete_tagged(&mut self, route: &str) -> bool;
    /// Whether an untagged pin of an earlier build is still listed (None:
    /// unknown). Untagged pins are never deleted.
    fn untagged_listed(&mut self, route: &str) -> Option<bool>;
}

struct IpPinReap {
    ip: IpTool,
}

impl PinReapOps for IpPinReap {
    fn delete_tagged(&mut self, route: &str) -> bool {
        del_ip6_route_with(self.ip, route)
    }

    fn untagged_listed(&mut self, route: &str) -> Option<bool> {
        untagged_pin_listed(self.ip, route)
    }
}

/// Test adapter: a delete closure. An untagged pin is never confirmed absent.
#[cfg(test)]
struct DeleteWith<'a>(&'a mut dyn FnMut(&str) -> bool);

#[cfg(test)]
impl PinReapOps for DeleteWith<'_> {
    fn delete_tagged(&mut self, route: &str) -> bool {
        (self.0)(route)
    }

    fn untagged_listed(&mut self, _route: &str) -> Option<bool> {
        None
    }
}

#[cfg(test)]
fn reap_ledger_file_with(path: &std::path::Path, delete: &mut dyn FnMut(&str) -> bool) {
    reap_ledger_file_with_liveness(
        path,
        None,
        &|owner| pid_alive(owner.pid),
        &mut DeleteWith(delete),
    );
}

fn reap_ledger_file_with_liveness(
    path: &std::path::Path,
    named_pid: Option<u32>,
    alive: &dyn Fn(&LedgerOwner) -> bool,
    ops: &mut dyn PinReapOps,
) {
    let Some((text, identity)) = read_private_ledger_identity(path) else {
        return;
    };
    let Some(owner) = ledger_owner(&text) else {
        return;
    };
    if named_pid.is_some_and(|named| named != owner.pid) {
        return;
    }
    let plan = plan_orphan_reap(&text, alive(&owner));
    if plan.skipped_live_owner {
        return;
    }
    let schema = ledger_schema(&text);
    let mut all_gone = true;
    for route in &plan.delete {
        let gone = match schema {
            LedgerSchema::Tagged => ops.delete_tagged(route),
            LedgerSchema::Untagged => ops.untagged_listed(route) == Some(false),
            LedgerSchema::Unknown => false,
        };
        if !gone {
            all_gone = false;
        }
    }
    match schema {
        LedgerSchema::Untagged if !all_gone => eprintln!(
            "aegis-client: {} records IPv6 WAN exclude pins of an earlier build; \
             they carry no protocol tag and are not deleted automatically. Delete \
             them by hand; the next start then removes the record.",
            path.display()
        ),
        LedgerSchema::Unknown => eprintln!(
            "aegis-client: {} records WAN exclude pins of another protocol; left alone.",
            path.display()
        ),
        _ => {}
    }
    // Keep the file while a pin may remain. Unlink only if the path still
    // names the inode that was read. This narrows, but does not close, the
    // window in which a writer with the same name could replace it.
    if all_gone && file_identity(path) == Some(identity) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
fn reap_exclude_dir_with(
    dir: &std::path::Path,
    alive: &dyn Fn(&LedgerOwner) -> bool,
    delete: &mut dyn FnMut(&str) -> bool,
) {
    reap_exclude_dir_ops(dir, alive, &mut DeleteWith(delete));
}

/// Reap every crash ledger in `dir` whose owner is not alive. A directory that
/// another user could write is not trusted.
fn reap_exclude_dir_ops(
    dir: &std::path::Path,
    alive: &dyn Fn(&LedgerOwner) -> bool,
    ops: &mut dyn PinReapOps,
) {
    if !dir_is_private(dir) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut ledgers: Vec<(String, Option<u32>)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|name| ledger_name_pid(&name).map(|pid| (name, pid)))
        .collect();
    ledgers.sort();
    for (name, named_pid) in ledgers {
        reap_ledger_file_with_liveness(&dir.join(name), named_pid, alive, ops);
    }
}

/// Liveness for the startup reap. A ledger from another boot is dead. With a
/// start time, the owner is alive only while its pid still has that start
/// time: a reused pid does not keep a dead client's pins. Without one (older
/// ledgers, or an unreadable stat), the pid decides, and a ledger naming this
/// pid was left by a crashed client with the same pid: nothing of this
/// process is armed yet.
fn startup_owner_alive(owner: &LedgerOwner) -> bool {
    if let (Some(recorded), Some(now)) = (owner.boot.as_deref(), current_boot_id()) {
        if recorded != now {
            return false;
        }
    }
    if let Some(start) = owner.start {
        match proc_start_time(owner.pid) {
            Ok(now) => return now == start,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
            Err(_) => {}
        }
    }
    owner.pid != std::process::id() && pid_alive(owner.pid)
}

/// Which process may run the startup reap. Only a privileged client
/// installs WAN pins: the engine refuses to arm without euid 0. A privsep
/// worker, or any other unprivileged process, never reaps and needs no
/// CAP_NET_ADMIN for it. The kernel-reported euid decides, not an
/// environment variable or config a root client could set to skip the reap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartupReapRole {
    Privileged,
    Unprivileged,
}

impl StartupReapRole {
    fn for_euid(euid: u32) -> Self {
        if euid == 0 {
            Self::Privileged
        } else {
            Self::Unprivileged
        }
    }

    fn of_this_process() -> Self {
        Self::for_euid(unsafe { libc::geteuid() })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartupReap {
    Ran,
    SkippedUnprivileged,
}

fn startup_reap_as(
    role: StartupReapRole,
    dir: &std::path::Path,
    alive: &dyn Fn(&LedgerOwner) -> bool,
    ops: &mut dyn PinReapOps,
) -> StartupReap {
    if role != StartupReapRole::Privileged {
        // The records stay for the next privileged start or the purge.
        return StartupReap::SkippedUnprivileged;
    }
    reap_exclude_dir_ops(dir, alive, ops);
    StartupReap::Ran
}

pub(crate) fn reap_orphaned_ipv6_excludes() -> StartupReap {
    startup_reap_as(
        StartupReapRole::of_this_process(),
        std::path::Path::new(EXCLUDE_LEDGER_DIR),
        &startup_owner_alive,
        &mut IpPinReap {
            ip: IpTool::BY_PATH,
        },
    )
}

/// The capture owner's WAN pin journal (F20 + F43): the client's ledger
/// format, owner identity and pin protocol, in the owner's own directory.
/// Only the root owner opens it; the unprivileged worker never does.
struct OwnerPinJournal<O: PinReapOps> {
    dir: std::path::PathBuf,
    ledger: ExcludeLedger,
    alive: fn(&LedgerOwner) -> bool,
    /// The `ip` of the owner's own checks (the protocol 242 listing).
    ip: IpTool,
    preflight: fn(IpTool) -> Result<(), String>,
    ops: O,
}

impl<O: PinReapOps> aegis_capture_privsep::route_plan::PinJournal for OwnerPinJournal<O> {
    fn reap(&mut self) {
        reap_exclude_dir_ops(&self.dir, &self.alive, &mut self.ops);
    }

    fn preflight(&mut self) -> Result<(), String> {
        (self.preflight)(self.ip)
    }

    fn record(&mut self, pins: &[String]) -> Result<(), String> {
        self.ledger.record_all(pins).map_err(|error| {
            format!(
                "BLOCKED_BY_EXCLUDE_LEDGER: cannot record the capture owner's WAN pins \
                 before adding them ({error}); refusing to arm (fail-closed)"
            )
        })
    }

    fn settle(&mut self) {
        let ops = &mut self.ops;
        disarm_wan_excludes(&self.ledger, &mut |route| ops.delete_tagged(route));
    }
}

/// `Hooks::pin_journal` of `aegis-client capture-helper serve`.
pub(crate) fn owner_pin_journal() -> Box<dyn aegis_capture_privsep::route_plan::PinJournal> {
    Box::new(owner_pin_journal_parts())
}

fn owner_pin_journal_parts() -> OwnerPinJournal<IpPinReap> {
    let dir = std::path::Path::new(aegis_capture_privsep::PIN_LEDGER_DIR);
    let ip = IpTool::owner();
    OwnerPinJournal {
        dir: dir.to_path_buf(),
        ledger: ExcludeLedger::at(dir, LedgerOwner::current(), None),
        alive: startup_owner_alive,
        ip,
        preflight: owner_proto_preflight,
        ops: IpPinReap { ip },
    }
}

/// The owner's protocol 242 check: pins recorded by the owner's ledgers and
/// by a root client's (a crashed root client before a switch to privsep)
/// are this installation's.
fn owner_proto_preflight(ip: IpTool) -> Result<(), String> {
    let mut recorded =
        recorded_tagged_routes(std::path::Path::new(aegis_capture_privsep::PIN_LEDGER_DIR));
    recorded.extend(recorded_tagged_routes(std::path::Path::new(
        EXCLUDE_LEDGER_DIR,
    )));
    exclude_proto_preflight_with(
        &read_rt_protos(),
        tagged_routes_listing(ip).as_deref(),
        &recorded,
    )
}

/// rt_protos files by path; None for a file that cannot be read.
type RtProtos = [(String, Option<String>)];

/// Refuse to arm when protocol 242 is not this client's alone: a local
/// rt_protos file names it, the route table cannot be listed, or it lists a
/// route of that protocol no ledger of this scheme records. Runs before any
/// pin is added, so a refusal changes nothing.
fn exclude_proto_preflight_with(
    rt_protos: &RtProtos,
    tagged_listing: Option<&str>,
    recorded: &[String],
) -> Result<(), String> {
    for (file, text) in rt_protos {
        let Some(text) = text else {
            return Err(format!(
                "BLOCKED_BY_EXCLUDE_PROTO_COLLISION: {file} cannot be read, so protocol \
                 {EXCLUDE_ROUTE_PROTO} may belong to another owner (fail-closed)"
            ));
        };
        if let Some(name) = rt_protos_foreign_name(text, EXCLUDE_ROUTE_PROTO) {
            return Err(format!(
                "BLOCKED_BY_EXCLUDE_PROTO_COLLISION: {file} names protocol \
                 {EXCLUDE_ROUTE_PROTO} `{name}`; WAN exclude pins need it to themselves \
                 (fail-closed)"
            ));
        }
    }
    let Some(listing) = tagged_listing else {
        return Err(format!(
            "BLOCKED_BY_EXCLUDE_PROTO_COLLISION: routes of protocol {EXCLUDE_ROUTE_PROTO} \
             cannot be listed (fail-closed)"
        ));
    };
    let recorded: Vec<PinKey> = recorded
        .iter()
        .filter_map(|route| route_pin_key(route))
        .collect();
    let unrecorded = listing
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter(|line| !listing_pin_key(line).is_some_and(|key| recorded.contains(&key)))
        .count();
    if unrecorded > 0 {
        return Err(format!(
            "BLOCKED_BY_EXCLUDE_PROTO_COLLISION: {unrecorded} route line(s) of protocol \
             {EXCLUDE_ROUTE_PROTO} are not pins this client recorded; nothing was \
             changed (fail-closed)"
        ));
    }
    Ok(())
}

/// The first name other than `aegis` that an rt_protos text gives `proto`
/// (decimal or 0x hex, as iproute2 reads it).
fn rt_protos_foreign_name(text: &str, proto: u8) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.split('#').next().unwrap_or("");
        let mut parts = line.split_whitespace();
        let (id, name) = (parts.next()?, parts.next()?);
        let value = match id.strip_prefix("0x").or_else(|| id.strip_prefix("0X")) {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => id.parse::<u32>().ok(),
        };
        (value == Some(u32::from(proto)) && name != "aegis").then(|| name.to_string())
    })
}

/// A pin's destination, gateway and device, compared after parsing so that
/// `ip` output (`<addr>` for a /128, `::ffff:0.0.0.0/96`) matches a ledger line.
#[derive(Debug, PartialEq, Eq)]
struct PinKey {
    destination: std::net::Ipv6Addr,
    prefix_len: u8,
    gateway: String,
    device: String,
}

fn pin_key(prefix: &str, gateway: &str, device: &str) -> Option<PinKey> {
    let (address, prefix_len) = match prefix.split_once('/') {
        Some((address, len)) => (address, len.parse::<u8>().ok()?),
        None => (prefix, 128),
    };
    let gateway = gateway
        .parse::<std::net::Ipv6Addr>()
        .map(|gateway| gateway.to_string())
        .unwrap_or_else(|_| gateway.to_string());
    Some(PinKey {
        destination: address.parse().ok()?,
        prefix_len,
        gateway,
        device: device.to_string(),
    })
}

fn route_pin_key(route: &str) -> Option<PinKey> {
    parse_owned_exclude_route(route)?;
    let tokens: Vec<&str> = route.split_whitespace().collect();
    pin_key(tokens[0], tokens[2], tokens[4])
}

/// One line of `ip -6 route show`. A multipath route, a route of another
/// type or table, or a line without a gateway and device is not a pin.
fn listing_pin_key(line: &str) -> Option<PinKey> {
    if line.starts_with(char::is_whitespace) {
        return None;
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let (destination, rest) = tokens.split_first()?;
    let (mut gateway, mut device) = (None, None);
    let mut index = 0;
    while index < rest.len() {
        let value = rest.get(index + 1).copied();
        match rest[index] {
            "nexthop" => return None,
            "via" if value == Some("inet6") => {
                gateway = rest.get(index + 2).copied();
                index += 3;
            }
            "via" => {
                gateway = value;
                index += 2;
            }
            "dev" => {
                device = value;
                index += 2;
            }
            "table" if !matches!(value, Some("main" | "254")) => return None,
            _ => index += 1,
        }
    }
    pin_key(destination, gateway?, device?)
}

/// rt_protos files iproute2 reads: the configuration, its drop-ins and the
/// defaults newer iproute2 installs outside /etc.
const RT_PROTOS_DIRS: [&str; 3] = ["/etc/iproute2", "/usr/share/iproute2", "/usr/lib/iproute2"];

fn read_rt_protos() -> Vec<(String, Option<String>)> {
    fn push(files: &mut Vec<(String, Option<String>)>, path: &std::path::Path) {
        match std::fs::read_to_string(path) {
            Ok(text) => files.push((path.display().to_string(), Some(text))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => files.push((path.display().to_string(), None)),
        }
    }
    let mut files = Vec::new();
    for dir in RT_PROTOS_DIRS {
        let dir = std::path::Path::new(dir);
        push(&mut files, &dir.join("rt_protos"));
        let drop_ins = dir.join("rt_protos.d");
        match std::fs::read_dir(&drop_ins) {
            Ok(entries) => {
                let mut paths: Vec<std::path::PathBuf> = entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
                    .collect();
                paths.sort();
                for path in paths {
                    push(&mut files, &path);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => files.push((drop_ins.display().to_string(), None)),
        }
    }
    files
}

/// Every route of protocol 242, in all tables. None when it cannot be listed.
fn tagged_routes_listing(ip: IpTool) -> Option<String> {
    let proto = EXCLUDE_ROUTE_PROTO.to_string();
    let out = ip
        .command()
        .args(["-6", "route", "show", "table", "all", "proto", &proto])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Pins recorded by tagged ledgers in `dir`, of any owner.
fn recorded_tagged_routes(dir: &std::path::Path) -> Vec<String> {
    if !dir_is_private(dir) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut routes = Vec::new();
    for name in entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| ledger_name_pid(name).is_some())
    {
        let Some((text, _)) = read_private_ledger_identity(&dir.join(&name)) else {
            continue;
        };
        if ledger_schema(&text) != LedgerSchema::Tagged {
            continue;
        }
        routes.extend(
            text.lines()
                .map(str::trim)
                .filter_map(|line| line.strip_prefix("route "))
                .filter(|route| parse_owned_exclude_route(route).is_some())
                .map(str::to_string),
        );
    }
    routes
}

fn exclude_proto_preflight() -> Result<(), String> {
    exclude_proto_preflight_with(
        &read_rt_protos(),
        tagged_routes_listing(IpTool::BY_PATH).as_deref(),
        &recorded_tagged_routes(std::path::Path::new(EXCLUDE_LEDGER_DIR)),
    )
}

#[cfg(test)]
#[path = "tun_udp_room_tests.rs"]
mod udp_room_tests;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_stop_removes_wan_excludes_and_not_the_real_default() {
        let removed = routes_removed_on_client_stop(&[
            "2001:db8:41::10/128 via 2001:db8:1::2 dev wan6".to_string(),
            "::ffff:0:0/96 via 2001:db8:1::2 dev wan6".to_string(),
            "default via 2001:db8:1::2 dev wan6".to_string(),
            "::/1 dev aegis-tun0".to_string(),
            "8000::/1 dev aegis-tun0".to_string(),
        ]);
        assert_eq!(
            removed,
            vec![
                "2001:db8:41::10/128 via 2001:db8:1::2 dev wan6".to_string(),
                "::ffff:0:0/96 via 2001:db8:1::2 dev wan6".to_string(),
            ]
        );
        assert!(removed.iter().all(|line| !line.starts_with("default")));
        assert!(removed.iter().all(|line| !line.contains("::/1")));
    }

    #[test]
    fn next_start_reaps_a_dead_owners_exclude_and_refuses_foreign_routes() {
        let text = "\
pid 4242
route default via 2001:db8:1::2 dev wan6
route ::/1 dev aegis-tun0
route 8000::/1 dev aegis-tun0
route 2001:db8:41::10/128 via 2001:db8:1::2 dev wan6
route ::ffff:0:0/96 via 2001:db8:1::2 dev wan6
route not a route
";
        let plan = plan_orphan_reap(text, false);
        assert!(!plan.skipped_live_owner);
        assert_eq!(
            plan.delete,
            vec![
                "2001:db8:41::10/128 via 2001:db8:1::2 dev wan6".to_string(),
                "::ffff:0:0/96 via 2001:db8:1::2 dev wan6".to_string(),
            ]
        );
    }

    #[test]
    fn next_start_does_not_reap_excludes_while_the_owner_is_alive() {
        let text = "\
pid 4242
route 2001:db8:41::10/128 via 2001:db8:1::2 dev wan6
";
        let plan = plan_orphan_reap(text, true);
        assert!(plan.skipped_live_owner);
        assert!(plan.delete.is_empty());
    }

    #[test]
    fn second_reap_of_an_empty_ledger_deletes_nothing() {
        let plan = plan_orphan_reap("", false);
        assert!(plan.delete.is_empty());
        assert!(!plan.skipped_live_owner);
    }

    #[test]
    fn an_armed_client_is_not_disarmed_before_stop() {
        let pin = "2001:db8:41::10/128 via 2001:db8:1::2 dev wan6";
        let ledger = ExcludeLedger::memory_only();
        ledger.record(pin);
        ledger.record("default via 2001:db8:1::2 dev wan6");
        assert_eq!(ledger.snapshot(), vec![pin.to_string()]);
        assert!(ledger.still_armed());
        assert_eq!(routes_removed_on_client_stop(&[]), Vec::<String>::new());
        assert_eq!(
            routes_removed_on_client_stop(&ledger.snapshot()),
            ledger.snapshot()
        );
    }

    #[test]
    fn this_process_is_alive_and_pid_zero_is_not() {
        assert!(pid_alive(std::process::id()));
        assert!(!pid_alive(0));
    }

    #[test]
    fn ledger_file_roundtrip_reaps_a_dead_owner_and_refuses_a_loose_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "aegis-f43-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("ipv6-exclude-routes");
        let pin = "2001:db8:41::10/128 via 2001:db8:1::2 dev wan6";
        let mut dead = 0u32;
        for candidate in (2..100_000).rev() {
            if !pid_alive(candidate) {
                dead = candidate;
                break;
            }
        }
        assert_ne!(dead, 0);
        write_ledger_file(
            &path,
            dead,
            &[
                pin.to_string(),
                "default via 2001:db8:1::2 dev wan6".to_string(),
                "::/1 dev aegis-tun0".to_string(),
            ],
        )
        .unwrap();
        let mut deleted = Vec::new();
        reap_ledger_file_with(&path, &mut |route| {
            deleted.push(route.to_string());
            true
        });
        assert_eq!(deleted, vec![pin.to_string()]);
        assert!(!path.exists());
        let mut again = Vec::new();
        reap_ledger_file_with(&path, &mut |route| {
            again.push(route.to_string());
            true
        });
        assert!(again.is_empty());

        write_ledger_file(&path, dead, &[pin.to_string()]).unwrap();
        let mut blocked = Vec::new();
        reap_ledger_file_with(&path, &mut |route| {
            blocked.push(route.to_string());
            false
        });
        assert_eq!(blocked, vec![pin.to_string()]);
        assert!(path.exists(), "a failed delete keeps the crash ledger");
        reap_ledger_file_with(&path, &mut |route| {
            blocked.push(route.to_string());
            true
        });
        assert!(!path.exists());

        write_ledger_file(&path, std::process::id(), &[pin.to_string()]).unwrap();
        let mut live = Vec::new();
        reap_ledger_file_with(&path, &mut |route| {
            live.push(route.to_string());
            true
        });
        assert!(live.is_empty());
        assert!(path.exists());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_private_ledger(&path).is_none());
        let mut loose = Vec::new();
        reap_ledger_file_with(&path, &mut |route| {
            loose.push(route.to_string());
            true
        });
        assert!(loose.is_empty());
        assert!(path.exists(), "a group-readable ledger is not reaped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // F43 r2: every WAN pin in the kernel must be findable by the next start
    // after SIGKILL. The fake table stands in for `ip -6 route`; deleting an
    // absent route succeeds, as `del_ip6_route` treats "No such process".
    // F43 r3 (T7): the table keeps each route's protocol and runs the exact
    // `ip` arguments the production code builds. An add of a listed route
    // fails (EEXIST); a delete naming a protocol removes only a route of that
    // protocol; an add without one is RTPROT_BOOT.

    const F43_GW: &str = "2001:db8:1::2";
    const F43_WAN: &str = "wan6";
    const F43_PID_A: u32 = 3_999_901;
    const F43_PID_B: u32 = 3_999_902;
    const F43_STATIC: u8 = 4;

    type FakeTable = std::rc::Rc<std::cell::RefCell<std::collections::BTreeMap<String, u8>>>;
    type FakeSet = std::rc::Rc<std::cell::RefCell<std::collections::BTreeSet<String>>>;

    #[derive(Clone, Default)]
    struct FakeWan {
        table: FakeTable,
        refuse: FakeSet,
        /// The add reports failure, but the kernel holds the route.
        lie: FakeSet,
        /// The delete fails and the route stays.
        stuck: FakeSet,
    }

    impl FakeWan {
        /// Every route in the table, of any protocol.
        fn pins(&self) -> Vec<String> {
            self.table.borrow().keys().cloned().collect()
        }

        fn proto_of(&self, route: &str) -> Option<u8> {
            self.table.borrow().get(route).copied()
        }

        /// A route someone else added, with its protocol.
        fn put(&self, route: &str, proto: u8) {
            self.table.borrow_mut().insert(route.to_string(), proto);
        }

        fn refuse_add(&self, route: &str) {
            self.refuse.borrow_mut().insert(route.to_string());
        }

        fn lie_on_add(&self, route: &str) {
            self.lie.borrow_mut().insert(route.to_string());
        }

        fn stick_on_del(&self, route: &str) {
            self.stuck.borrow_mut().insert(route.to_string());
        }

        /// Run `ip` arguments `-6 route add|del <prefix> via <gw> dev <dev>
        /// [proto <n>]` against the table.
        fn ip(&self, argv: &[String]) -> bool {
            assert!(argv.len() == 8 || argv.len() == 10, "argv {argv:?}");
            assert_eq!(argv[..2], ["-6".to_string(), "route".to_string()]);
            let route = argv[3..8].join(" ");
            let proto = match argv.get(8).map(String::as_str) {
                None => None,
                Some("proto") => Some(argv[9].parse::<u8>().unwrap()),
                Some(other) => panic!("unexpected argument {other}"),
            };
            let mut table = self.table.borrow_mut();
            match argv[2].as_str() {
                "add" => {
                    if table.contains_key(&route) {
                        return false;
                    }
                    table.insert(route, proto.unwrap_or(UNTAGGED_PIN_PROTO));
                    true
                }
                "del" => {
                    if proto.is_none_or(|proto| table.get(&route) == Some(&proto)) {
                        return table.remove(&route).is_some() || proto.is_none();
                    }
                    // A miss is "No such process"; the production rule decides
                    // with `ip -6 route show exact <prefix> proto <n>`, which
                    // lists a route to the gateway on any device.
                    let listed = |pin: &str| {
                        let mut want = pin.split_whitespace();
                        let (prefix, gateway) = (want.next(), want.nth(1));
                        Some(table.iter().any(|(have, have_proto)| {
                            let mut parts = have.split_whitespace();
                            Some(*have_proto) == proto
                                && parts.next() == prefix
                                && parts.nth(1) == gateway
                        }))
                    };
                    del_failure_means_absent(
                        "RTNETLINK answers: No such process\n",
                        &route,
                        &mut |pin| listed(pin),
                    )
                }
                verb => panic!("unexpected verb {verb}"),
            }
        }

        /// Delete as the client does; absence is success.
        fn delete(&self, route: &str) -> bool {
            self.ip(&pin_route_argv("del", route))
        }
    }

    impl WanRouteOps for FakeWan {
        fn add(&mut self, route: &str) -> bool {
            if self.refuse.borrow().contains(route) {
                return false;
            }
            self.ip(&pin_route_argv("add", route)) && !self.lie.borrow().contains(route)
        }

        fn del(&mut self, route: &str) -> bool {
            if self.stuck.borrow().contains(route) {
                return false;
            }
            self.delete(route)
        }
    }

    impl PinReapOps for FakeWan {
        fn delete_tagged(&mut self, route: &str) -> bool {
            self.del(route)
        }

        fn untagged_listed(&mut self, route: &str) -> Option<bool> {
            Some(self.proto_of(route) == Some(UNTAGGED_PIN_PROTO))
        }
    }

    /// Field 22 of /proc/<pid>/stat, read independently of the code under test.
    fn f43_proc_start(pid: u32) -> u64 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let (_, rest) = stat.rsplit_once(')').unwrap();
        rest.split_whitespace().nth(19).unwrap().parse().unwrap()
    }

    fn f43_boot_id() -> String {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
            .to_string()
    }

    /// A private ledger file written by hand, as an earlier process left it.
    fn f43_write_ledger_text(path: &std::path::Path, text: &str) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn f43_dir(tag: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "aegis-f43r2-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn f43_relay(n: u16) -> Ipv6Address {
        Ipv6Address::new(0x2001, 0xdb8, 0x41, 0, 0, 0, 0, n)
    }

    fn f43_pin(n: u16) -> String {
        format!("{}/128 via {F43_GW} dev {F43_WAN}", f43_relay(n))
    }

    /// Ledger files the next start would read, with their route lines.
    fn f43_recorded(dir: &std::path::Path) -> Vec<String> {
        let mut routes = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.starts_with('.') {
                continue;
            }
            let text = std::fs::read_to_string(dir.join(&name)).unwrap();
            for line in text.lines() {
                if let Some(route) = line.strip_prefix("route ") {
                    routes.push(route.to_string());
                }
            }
        }
        routes.sort();
        routes
    }

    #[test]
    fn ledger_write_failure_never_leaves_an_untracked_wan_pin() {
        let steps = [
            LedgerStep::Open,
            LedgerStep::Write,
            LedgerStep::SyncFile,
            LedgerStep::Rename,
            LedgerStep::SyncDir,
        ];
        let mut failures = Vec::new();
        for step in steps {
            let dir = f43_dir("write-fault");
            let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, Some(step));
            let wan = FakeWan::default();
            let mut installed = Vec::new();
            let armed = install_wan_excludes(
                Some(&ledger),
                F43_GW,
                F43_WAN,
                &[f43_relay(0x10)],
                &mut wan.clone(),
                &mut installed,
            );
            let before_kill = wan.pins();
            // SIGKILL: no guard, no stop thread. The next start sees only disk.
            reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
            let left = wan.pins();
            if !left.is_empty() {
                failures.push(format!(
                    "{step:?}: armed={armed:?} installed_before_kill={before_kill:?} \
                     untracked_after_next_start={left:?}"
                ));
            } else if armed.is_ok() {
                failures.push(format!("{step:?}: armed without a ledger record"));
            } else if !armed
                .as_ref()
                .unwrap_err()
                .starts_with("BLOCKED_BY_EXCLUDE_LEDGER")
            {
                failures.push(format!("{step:?}: wrong refusal {armed:?}"));
            } else if !f43_recorded(&dir).is_empty() {
                failures.push(format!(
                    "{step:?}: next start left records {:?}",
                    f43_recorded(&dir)
                ));
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
        assert!(
            failures.is_empty(),
            "a ledger write failure must refuse the pin: {failures:#?}"
        );
    }

    #[test]
    fn a_second_client_does_not_overwrite_a_crashed_clients_ledger() {
        let dir = f43_dir("two-writers");
        let wan = FakeWan::default();
        let a = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let b = ExcludeLedger::in_dir(&dir, F43_PID_B, None);
        assert!(pin_wan_exclude(Some(&a), &f43_pin(0xa), &mut wan.clone()).unwrap());
        assert!(pin_wan_exclude(Some(&b), &f43_pin(0xb), &mut wan.clone()).unwrap());
        // A is SIGKILLed; B is still running.
        reap_exclude_dir_with(&dir, &|owner| owner.pid == F43_PID_B, &mut |route| {
            wan.delete(route)
        });
        assert_eq!(
            wan.pins(),
            vec![f43_pin(0xb)],
            "the crashed client's pin stays while the live client keeps its own"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clean_stop_does_not_remove_another_clients_ledger() {
        let dir = f43_dir("stop-removes");
        let wan = FakeWan::default();
        let a = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let b = ExcludeLedger::in_dir(&dir, F43_PID_B, None);
        assert!(pin_wan_exclude(Some(&b), &f43_pin(0xb), &mut wan.clone()).unwrap());
        assert!(pin_wan_exclude(Some(&a), &f43_pin(0xa), &mut wan.clone()).unwrap());
        // B stops cleanly, then A is SIGKILLed.
        disarm_wan_excludes(&b, &mut |route| wan.delete(route));
        assert_eq!(wan.pins(), vec![f43_pin(0xa)]);
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(
            wan.pins().is_empty(),
            "B's stop removed A's ledger: {:?}",
            wan.pins()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pin_armed_while_stop_runs_stays_in_the_ledger() {
        let dir = f43_dir("arm-during-stop");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(1), &mut wan.clone()).unwrap());
        let mut late = Some(f43_pin(2));
        disarm_wan_excludes(&ledger, &mut |route| {
            if let Some(pin) = late.take() {
                assert!(pin_wan_exclude(Some(&ledger), &pin, &mut wan.clone()).unwrap());
            }
            wan.delete(route)
        });
        assert_eq!(wan.pins(), vec![f43_pin(2)]);
        // SIGKILL after the stop thread ran: the late pin must still be found.
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(
            wan.pins().is_empty(),
            "stop forgot a pin it never deleted: {:?}",
            wan.pins()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_recorded_pin_is_reaped_after_sigkill_and_a_live_owner_is_not() {
        let dir = f43_dir("control");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let mut installed = Vec::new();
        install_wan_excludes(
            Some(&ledger),
            F43_GW,
            F43_WAN,
            &[f43_relay(0x10)],
            &mut wan.clone(),
            &mut installed,
        )
        .unwrap();
        let expected = vec![
            f43_pin(0x10),
            format!("::ffff:0:0/96 via {F43_GW} dev {F43_WAN}"),
        ];
        assert_eq!(
            installed,
            vec![
                format!("::ffff:0:0/96 via {F43_GW} dev {F43_WAN}"),
                f43_pin(0x10),
            ]
        );
        assert_eq!(f43_recorded(&dir), expected);
        reap_exclude_dir_with(&dir, &|owner| owner.pid == F43_PID_A, &mut |route| {
            wan.delete(route)
        });
        assert_eq!(wan.pins(), expected, "a live owner keeps its pins");
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(wan.pins().is_empty());
        assert!(f43_recorded(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_route_add_leaves_no_recorded_intent_or_pin() {
        let dir = f43_dir("add-fails");
        let wan = FakeWan::default();
        wan.refuse_add(&f43_pin(0x10));
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let mut installed = Vec::new();
        let armed = install_wan_excludes(
            Some(&ledger),
            F43_GW,
            F43_WAN,
            &[f43_relay(0x10)],
            &mut wan.clone(),
            &mut installed,
        );
        assert!(armed.unwrap_err().starts_with("BLOCKED_BY_RELAY_LOOP"));
        assert!(wan.pins().is_empty(), "partial pins are rolled back");
        assert!(!f43_recorded(&dir).contains(&f43_pin(0x10)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_start_tolerates_an_intent_without_a_route() {
        let dir = f43_dir("intent-only");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(7), &mut wan.clone()).unwrap());
        // The route vanished (crash between intent and add, or link loss).
        wan.delete(&f43_pin(7));
        let mut asked = Vec::new();
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| {
            asked.push(route.to_string());
            wan.delete(route)
        });
        assert_eq!(asked, vec![f43_pin(7)]);
        assert!(f43_recorded(&dir).is_empty(), "the intent is cleared");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ledger_failure_after_the_first_pin_rolls_it_back() {
        use std::os::unix::fs::PermissionsExt;
        struct Fails<'a> {
            wan: FakeWan,
            dir: &'a std::path::Path,
        }
        impl WanRouteOps for Fails<'_> {
            fn add(&mut self, route: &str) -> bool {
                let added = self.wan.add(route);
                // The ledger directory stops being private after the first pin.
                std::fs::set_permissions(self.dir, std::fs::Permissions::from_mode(0o777)).unwrap();
                added
            }
            fn del(&mut self, route: &str) -> bool {
                self.wan.del(route)
            }
        }
        let dir = f43_dir("second-write");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let mut installed = Vec::new();
        let armed = install_wan_excludes(
            Some(&ledger),
            F43_GW,
            F43_WAN,
            &[f43_relay(0x10)],
            &mut Fails {
                wan: wan.clone(),
                dir: &dir,
            },
            &mut installed,
        );
        assert!(
            armed.unwrap_err().starts_with("BLOCKED_BY_EXCLUDE_LEDGER"),
            "the second record failed"
        );
        assert!(installed.is_empty());
        assert!(wan.pins().is_empty(), "the first pin is rolled back");
        assert!(!ledger.still_armed());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stop_during_a_pin_add_never_forgets_the_pin() {
        let dir = f43_dir("stop-during-add");
        let ledger = Arc::new(ExcludeLedger::in_dir(&dir, F43_PID_A, None));
        let table = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let (inside_add, wait_inside) = std::sync::mpsc::channel();
        let pin = f43_pin(9);
        struct SlowAdd {
            table: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
            inside_add: std::sync::mpsc::Sender<()>,
        }
        impl WanRouteOps for SlowAdd {
            fn add(&mut self, route: &str) -> bool {
                self.inside_add.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(100));
                self.table.lock().unwrap().insert(route.to_string());
                true
            }
            fn del(&mut self, route: &str) -> bool {
                self.table.lock().unwrap().remove(route);
                true
            }
        }
        let arm = {
            let ledger = Arc::clone(&ledger);
            let mut ops = SlowAdd {
                table: Arc::clone(&table),
                inside_add,
            };
            let pin = pin.clone();
            std::thread::spawn(move || ledger.install(&pin, &mut ops).unwrap())
        };
        wait_inside.recv().unwrap();
        // The stop thread runs while `ip route add` is still in flight.
        disarm_wan_excludes(&ledger, &mut |route| {
            table.lock().unwrap().remove(route);
            true
        });
        assert!(arm.join().unwrap());
        let installed: Vec<String> = table.lock().unwrap().iter().cloned().collect();
        let recorded = f43_recorded(&dir);
        assert!(
            installed.iter().all(|route| recorded.contains(route)),
            "installed {installed:?} but recorded {recorded:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_treats_a_ledger_with_this_pid_as_a_crashed_predecessor() {
        assert!(!startup_owner_alive(&LedgerOwner::pid_only(
            std::process::id()
        )));
        assert!(!startup_owner_alive(&LedgerOwner::pid_only(0)));
        assert!(
            startup_owner_alive(&LedgerOwner::pid_only(1)),
            "pid 1 is alive"
        );
    }

    #[test]
    fn ledger_files_are_private_named_by_pid_and_leave_no_temp_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = f43_dir("layout");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(4), &mut wan.clone()).unwrap());
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec![format!("{EXCLUDE_LEDGER_STEM}.{F43_PID_A}")]);
        let file = dir.join(&names[0]);
        assert_eq!(file.symlink_metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(dir.symlink_metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!(
                "pid {F43_PID_A}\nproto {EXCLUDE_ROUTE_PROTO}\nroute {}\n",
                f43_pin(4)
            )
        );
        ledger.forget(&[f43_pin(4)]);
        assert!(!file.exists(), "an empty ledger leaves no file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_start_skips_a_ledger_whose_name_and_pid_disagree() {
        let dir = f43_dir("name-pid");
        let wan = FakeWan::default();
        wan.clone().add(&f43_pin(5));
        let path = dir.join(format!("{EXCLUDE_LEDGER_STEM}.{F43_PID_B}"));
        write_ledger_file(&path, F43_PID_A, &[f43_pin(5)]).unwrap();
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert_eq!(wan.pins(), vec![f43_pin(5)]);
        assert!(path.exists());
        assert_eq!(ledger_name_pid(EXCLUDE_LEDGER_STEM), Some(None));
        assert_eq!(ledger_name_pid("ipv6-exclude-routes.42"), Some(Some(42)));
        assert_eq!(ledger_name_pid("ipv6-exclude-routes.0"), None);
        assert_eq!(ledger_name_pid("ipv6-exclude-routes.4x"), None);
        assert_eq!(ledger_name_pid(".ipv6-exclude-routes.42.tmp"), None);
        assert_eq!(ledger_name_pid("ipv6-exclude-routes.42.tmp"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_start_does_not_trust_a_writable_ledger_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = f43_dir("loose-dir");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(6), &mut wan.clone()).unwrap());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert_eq!(wan.pins(), vec![f43_pin(6)]);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(wan.pins().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_reaps_a_ledger_whose_pid_now_names_another_process() {
        // pid 1 is alive, but it did not write this ledger: its start time
        // differs. The pid was reused after the client died.
        let dir = f43_dir("pid-reused");
        let wan = FakeWan::default();
        wan.clone().add(&f43_pin(0x21));
        let start = f43_proc_start(1) + 1;
        f43_write_ledger_text(
            &dir.join(format!("{EXCLUDE_LEDGER_STEM}.1")),
            &format!(
                "pid 1\nboot {}\nstart {start}\nproto 242\nroute {}\n",
                f43_boot_id(),
                f43_pin(0x21)
            ),
        );
        reap_exclude_dir_with(&dir, &startup_owner_alive, &mut |route| wan.delete(route));
        assert!(
            wan.pins().is_empty(),
            "a reused pid kept a dead client's pin: {:?}",
            wan.pins()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_reaps_a_ledger_from_another_boot() {
        let dir = f43_dir("other-boot");
        let wan = FakeWan::default();
        wan.clone().add(&f43_pin(0x22));
        f43_write_ledger_text(
            &dir.join(format!("{EXCLUDE_LEDGER_STEM}.1")),
            &format!(
                "pid 1\nboot 00000000-0000-4000-8000-000000000000\nstart {}\nproto 242\nroute {}\n",
                f43_proc_start(1),
                f43_pin(0x22)
            ),
        );
        reap_exclude_dir_with(&dir, &startup_owner_alive, &mut |route| wan.delete(route));
        assert!(
            wan.pins().is_empty(),
            "a ledger from another boot was kept: {:?}",
            wan.pins()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_keeps_a_live_owner_with_the_same_start_time() {
        let dir = f43_dir("live-start");
        let wan = FakeWan::default();
        wan.clone().add(&f43_pin(0x23));
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        f43_write_ledger_text(
            &dir.join(format!("{EXCLUDE_LEDGER_STEM}.{pid}")),
            &format!(
                "pid {pid}\nboot {}\nstart {}\nproto 242\nroute {}\n",
                f43_boot_id(),
                f43_proc_start(pid),
                f43_pin(0x23)
            ),
        );
        reap_exclude_dir_with(&dir, &startup_owner_alive, &mut |route| wan.delete(route));
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(wan.pins(), vec![f43_pin(0x23)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_ledger_keeps_the_pins_of_a_predecessor_with_the_same_pid() {
        let dir = f43_dir("same-pid");
        let wan = FakeWan::default();
        // A crashed client with this pid left a pin the startup reap could
        // not delete.
        wan.clone().add(&f43_pin(0x31));
        write_ledger_file(
            &dir.join(format!("{EXCLUDE_LEDGER_STEM}.{F43_PID_A}")),
            F43_PID_A,
            &[f43_pin(0x31)],
        )
        .unwrap();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(0x32), &mut wan.clone()).unwrap());
        // SIGKILL, then the next start.
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(
            wan.pins().is_empty(),
            "the predecessor's pin left the ledger: {:?}",
            wan.pins()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_add_that_left_the_route_is_deleted_before_its_record_goes() {
        let dir = f43_dir("add-lies");
        let wan = FakeWan::default();
        wan.lie_on_add(&f43_pin(0x41));
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(!pin_wan_exclude(Some(&ledger), &f43_pin(0x41), &mut wan.clone()).unwrap());
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(
            wan.pins().is_empty(),
            "a failed add left an untracked pin: {:?}",
            wan.pins()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_add_whose_route_stays_keeps_its_record() {
        let dir = f43_dir("add-lies-del-stuck");
        let wan = FakeWan::default();
        wan.lie_on_add(&f43_pin(0x42));
        wan.stick_on_del(&f43_pin(0x42));
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(!pin_wan_exclude(Some(&ledger), &f43_pin(0x42), &mut wan.clone()).unwrap());
        assert_eq!(f43_recorded(&dir), vec![f43_pin(0x42)]);
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(wan.pins().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_readd_keeps_the_record_made_before() {
        let dir = f43_dir("readd");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(0x43), &mut wan.clone()).unwrap());
        wan.refuse_add(&f43_pin(0x43));
        assert!(!pin_wan_exclude(Some(&ledger), &f43_pin(0x43), &mut wan.clone()).unwrap());
        assert_eq!(
            f43_recorded(&dir),
            vec![f43_pin(0x43)],
            "a record made before this call was dropped"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cannot_find_device_is_not_absence_while_the_table_lists_the_pin() {
        let pin = f43_pin(0x51);
        let missing_dev = "Cannot find device \"wan6\"\n";
        assert!(
            !del_failure_means_absent(missing_dev, &pin, &mut |_| Some(true)),
            "a renamed device keeps the route"
        );
        assert!(!del_failure_means_absent(missing_dev, &pin, &mut |_| None));
        assert!(del_failure_means_absent(missing_dev, &pin, &mut |_| Some(
            false
        )));
        // Review P2-R7-1: "No such process" only says the exact tuple is
        // gone. With the device renamed and its old name reused, the pin
        // stays listed under the new name and must keep its record.
        for absent in [
            "RTNETLINK answers: No such process\n",
            "RTNETLINK answers: No such file or directory\n",
        ] {
            assert!(
                !del_failure_means_absent(absent, &pin, &mut |_| Some(true)),
                "{absent}: the table still lists the pin"
            );
            assert!(
                !del_failure_means_absent(absent, &pin, &mut |_| None),
                "{absent}: the table cannot be read"
            );
            assert!(del_failure_means_absent(absent, &pin, &mut |_| Some(false)));
        }
        assert!(!del_failure_means_absent(
            "RTNETLINK answers: Operation not permitted\n",
            &pin,
            &mut |_| Some(false)
        ));
    }

    #[test]
    fn a_pin_on_a_renamed_device_whose_old_name_is_reused_keeps_its_record() {
        let dir = f43_dir("rename-reuse");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(0x52), &mut wan.clone()).unwrap());
        // SIGKILL. wan6 is renamed wan6x and keeps the pin; another interface
        // takes the name wan6, so deleting the recorded tuple gives ESRCH.
        let renamed = format!("{}/128 via {F43_GW} dev wan6x", f43_relay(0x52));
        wan.table.borrow_mut().clear();
        wan.put(&renamed, EXCLUDE_ROUTE_PROTO);
        reap_exclude_dir_ops(&dir, &|_| false, &mut wan.clone());
        assert_eq!(
            f43_recorded(&dir),
            vec![f43_pin(0x52)],
            "the record went while the pin is listed on wan6x"
        );
        assert_eq!(wan.pins(), vec![renamed.clone()]);
        // Once the device has its old name back, the next start deletes it.
        wan.table.borrow_mut().clear();
        wan.put(&f43_pin(0x52), EXCLUDE_ROUTE_PROTO);
        reap_exclude_dir_ops(&dir, &|_| false, &mut wan.clone());
        assert!(wan.pins().is_empty());
        assert!(f43_recorded(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_reap_runs_before_config_load_and_device_issuance() {
        let main = include_str!("../../main.rs");
        let body = &main[main.find("async fn run_client_inner(").unwrap()..];
        let reap = body.find("reap_orphaned_ipv6_excludes();").unwrap();
        for later in [
            "runtime_jsonl::init(",
            "config::load_config(&path)",
            "device_renewal::validate(",
            "device_renewal::Supervisor::start(",
        ] {
            let at = body
                .find(later)
                .unwrap_or_else(|| panic!("{later} not found"));
            assert!(
                reap < at,
                "a start that fails at {later} never reaps a crashed client's pins"
            );
        }
    }

    // T13: the startup reap belongs to the privileged process only.
    #[test]
    fn a_privsep_worker_never_runs_the_startup_reap() {
        let dir = f43_dir("worker-role");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(0x81), &mut wan.clone()).unwrap());
        // SIGKILL; the next process to start is the unprivileged worker.
        let mut asked = Vec::new();
        let outcome = startup_reap_as(
            StartupReapRole::for_euid(999),
            &dir,
            &|_| false,
            &mut DeleteWith(&mut |route| {
                asked.push(route.to_string());
                wan.delete(route)
            }),
        );
        assert_eq!(outcome, StartupReap::SkippedUnprivileged);
        assert!(asked.is_empty(), "the worker asked to delete {asked:?}");
        assert_eq!(wan.pins(), vec![f43_pin(0x81)]);
        assert_eq!(
            f43_recorded(&dir),
            vec![f43_pin(0x81)],
            "the record stays for the next privileged start"
        );
        let outcome = startup_reap_as(
            StartupReapRole::for_euid(0),
            &dir,
            &|_| false,
            &mut DeleteWith(&mut |route| wan.delete(route)),
        );
        assert_eq!(outcome, StartupReap::Ran);
        assert!(wan.pins().is_empty());
        assert!(f43_recorded(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_startup_reap_role_is_the_effective_uid() {
        assert_eq!(StartupReapRole::for_euid(0), StartupReapRole::Privileged);
        assert_eq!(StartupReapRole::for_euid(1), StartupReapRole::Unprivileged);
        assert_eq!(
            StartupReapRole::for_euid(u32::MAX),
            StartupReapRole::Unprivileged
        );
        // Never run the production reap as root here: it edits real routes.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                reap_orphaned_ipv6_excludes(),
                StartupReap::SkippedUnprivileged
            );
        }
    }

    // F20 + F43 (composite-5 review P2-C5-2): the capture owner records its
    // WAN pins durably before adding them, reaps a dead owner's pins and
    // drops a record only once its pin is gone.
    fn owner_run(wan: &FakeWan) -> impl FnMut(&[String]) -> bool + '_ {
        move |argv: &[String]| {
            if argv.len() >= 8 && argv[..2] == ["-6", "route"] && argv[4] == "via" {
                wan.ip(argv)
            } else {
                true
            }
        }
    }

    fn owner_journal(
        dir: &std::path::Path,
        pid: u32,
        alive: fn(&LedgerOwner) -> bool,
        preflight: fn(IpTool) -> Result<(), String>,
        wan: &FakeWan,
    ) -> OwnerPinJournal<FakeWan> {
        OwnerPinJournal {
            dir: dir.to_path_buf(),
            ledger: ExcludeLedger::in_dir(dir, pid, None),
            alive,
            ip: IpTool::BY_PATH,
            preflight,
            ops: wan.clone(),
        }
    }

    // Review P2-R7-1 for the owner: a pin left on a renamed device whose old
    // name was reused keeps its record through the stop and the next reap.
    #[test]
    fn a_capture_owner_keeps_the_record_of_a_pin_on_a_renamed_device() {
        use aegis_capture_privsep::route_plan::{self, PinJournal};
        let dir = f43_dir("owner-rename");
        let wan = FakeWan::default();
        let ifname = aegis_capture_privsep::wire::IfName::new("aegis-tun0").unwrap();
        let plan = route_plan::plan(
            &ifname,
            aegis_capture_privsep::ANCHOR,
            Some((F43_GW, F43_WAN)),
            &[f43_relay(0xa4)],
        )
        .unwrap();
        let mut journal = owner_journal(&dir, F43_PID_A, |_| false, |_| Ok(()), &wan);
        let applied = route_plan::start(&plan, &mut journal, owner_run(&wan)).unwrap();
        // wan6 is renamed wan6x with its routes; another interface takes wan6.
        let moved: Vec<String> = wan
            .pins()
            .iter()
            .map(|pin| pin.replace(" dev wan6", " dev wan6x"))
            .collect();
        wan.table.borrow_mut().clear();
        for pin in &moved {
            wan.put(pin, EXCLUDE_ROUTE_PROTO);
        }
        route_plan::stop(&applied, &mut journal, owner_run(&wan));
        assert_eq!(
            f43_recorded(&dir).len(),
            2,
            "the stop dropped records of pins listed on wan6x"
        );
        let mut next = owner_journal(&dir, F43_PID_B, |_| false, |_| Ok(()), &wan);
        next.reap();
        assert_eq!(f43_recorded(&dir).len(), 2, "the reap dropped them");
        assert_eq!(wan.pins().len(), 2);
        // The old name is back: the next owner start deletes both.
        wan.table.borrow_mut().clear();
        for pin in &moved {
            wan.put(&pin.replace(" dev wan6x", " dev wan6"), EXCLUDE_ROUTE_PROTO);
        }
        next.reap();
        assert!(wan.pins().is_empty(), "left: {:?}", wan.pins());
        assert!(f43_recorded(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Owner review item 3: the journal runs the owner's pinned `ip`.
    #[test]
    fn the_capture_owner_journal_runs_the_pinned_ip() {
        let journal = owner_pin_journal_parts();
        assert!(
            aegis_capture_privsep::IP_CANDIDATES.contains(&journal.ip.program),
            "the owner journal resolves {:?} by PATH",
            journal.ip.program
        );
        assert!(journal.ip.pinned);
        assert_eq!(journal.ops.ip, journal.ip);
        let command = journal.ip.command();
        let path: Vec<_> = command
            .get_envs()
            .filter(|(key, _)| *key == "PATH")
            .filter_map(|(_, value)| value)
            .collect();
        assert_eq!(
            path,
            vec![std::ffi::OsStr::new(aegis_capture_privsep::TOOL_PATH)]
        );
    }

    #[test]
    fn a_sigkilled_capture_owner_leaves_no_wan_pin_after_a_new_endpoint() {
        use aegis_capture_privsep::route_plan::{self, PinJournal};
        let dir = f43_dir("owner-sigkill");
        let wan = FakeWan::default();
        let ifname = aegis_capture_privsep::wire::IfName::new("aegis-tun0").unwrap();
        let gateway = Some((F43_GW, F43_WAN));
        let anchor = aegis_capture_privsep::ANCHOR;
        // Owner A pins the old relay endpoint, then is SIGKILLed: no stop.
        let plan_a = route_plan::plan(&ifname, anchor, gateway, &[f43_relay(0xa1)]).unwrap();
        let mut journal_a = owner_journal(&dir, F43_PID_A, |_| false, |_| Ok(()), &wan);
        journal_a.reap();
        route_plan::start(&plan_a, &mut journal_a, owner_run(&wan)).unwrap();
        assert!(wan.pins().contains(&f43_pin(0xa1)));
        // systemd restarts the owner (pid B); the relay now has a new address.
        let plan_b = route_plan::plan(&ifname, anchor, gateway, &[f43_relay(0xa2)]).unwrap();
        let mut journal_b = owner_journal(
            &dir,
            F43_PID_B,
            |owner| owner.pid == F43_PID_B,
            |_| Ok(()),
            &wan,
        );
        journal_b.reap();
        let applied = route_plan::start(&plan_b, &mut journal_b, owner_run(&wan)).unwrap();
        assert!(
            !wan.pins().contains(&f43_pin(0xa1)),
            "the dead owner's pin to the old endpoint stayed: {:?}",
            wan.pins()
        );
        assert!(wan.pins().contains(&f43_pin(0xa2)));
        route_plan::stop(&applied, &mut journal_b, owner_run(&wan));
        assert!(
            wan.pins().is_empty(),
            "pins after a clean stop: {:?}",
            wan.pins()
        );
        assert!(f43_recorded(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_capture_owner_that_cannot_record_or_own_its_pins_changes_no_route() {
        use aegis_capture_privsep::route_plan;
        use std::os::unix::fs::PermissionsExt;
        let ifname = aegis_capture_privsep::wire::IfName::new("aegis-tun0").unwrap();
        let plan = route_plan::plan(
            &ifname,
            aegis_capture_privsep::ANCHOR,
            Some((F43_GW, F43_WAN)),
            &[f43_relay(0xa3)],
        )
        .unwrap();
        let wan = FakeWan::default();
        let dir = f43_dir("owner-unrecorded");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let mut journal = owner_journal(&dir, F43_PID_A, |_| false, |_| Ok(()), &wan);
        let mut commands = Vec::new();
        let refused = route_plan::start(&plan, &mut journal, |argv| {
            commands.push(argv.to_vec());
            true
        });
        assert!(refused
            .unwrap_err()
            .starts_with("BLOCKED_BY_EXCLUDE_LEDGER"));
        assert!(commands.is_empty(), "routes changed: {commands:?}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut journal = owner_journal(
            &dir,
            F43_PID_A,
            |_| false,
            |_| Err("BLOCKED_BY_EXCLUDE_PROTO_COLLISION: test".to_string()),
            &wan,
        );
        let refused = route_plan::start(&plan, &mut journal, |argv| {
            commands.push(argv.to_vec());
            true
        });
        assert!(refused
            .unwrap_err()
            .starts_with("BLOCKED_BY_EXCLUDE_PROTO_COLLISION"));
        assert!(commands.is_empty(), "routes changed: {commands:?}");
        assert!(f43_recorded(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_capture_owner_reaps_before_anything_can_fail() {
        let helper = include_str!("../../../../aegis-capture-privsep/src/helper.rs");
        let serve = &helper[helper.find("fn serve(").unwrap()..];
        let root = serve.find("libc::geteuid() } != 0").unwrap();
        let reap = serve
            .find("journal.reap();")
            .expect("the owner never reaps a dead owner's pins");
        assert!(root < reap, "the reap runs before the root check");
        for later in [
            "resolve_worker(",
            "admit_runtime_dir(",
            "route_plan::plan_with_mtu(",
            "create_tun(",
            "route_plan::start(",
        ] {
            let at = serve
                .find(later)
                .unwrap_or_else(|| panic!("{later} not found"));
            assert!(reap < at, "an owner that fails at {later} never reaps");
        }
    }

    // T7: every pin names protocol 242; a route of another protocol is never
    // deleted; untagged pins of earlier builds are never deleted; anything
    // else using 242 refuses the start before a pin is added.
    #[test]
    fn wan_pins_name_protocol_242_on_add_delete_and_listing() {
        let pin = f43_pin(0x91);
        let tag = ["proto".to_string(), "242".to_string()];
        assert_eq!(EXCLUDE_ROUTE_PROTO, 242);
        for verb in ["add", "del"] {
            let argv = pin_route_argv(verb, &pin);
            assert_eq!(argv[..3], ["-6", "route", verb].map(str::to_string));
            assert_eq!(argv[3..8].join(" "), pin);
            assert_eq!(argv[8..], tag, "{verb} without the pin protocol");
        }
        let listing = tagged_pin_listing_argv("2001:db8:41::91/128");
        assert_eq!(
            listing[..5],
            ["-6", "route", "show", "exact", "2001:db8:41::91/128"].map(str::to_string)
        );
        assert_eq!(listing[5..], tag, "a listing of other protocols");
        assert_eq!(
            untagged_pin_listing_argv("::ffff:0:0/96")[5..],
            ["proto".to_string(), "3".to_string()]
        );
    }

    #[test]
    fn a_route_of_the_same_tuple_and_another_protocol_is_never_deleted() {
        let dir = f43_dir("other-proto");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(0x92), &mut wan.clone()).unwrap());
        assert_eq!(wan.proto_of(&f43_pin(0x92)), Some(EXCLUDE_ROUTE_PROTO));
        // SIGKILL. The pin goes with a link flap, and someone else adds the
        // same prefix, gateway and device as a static route.
        wan.table.borrow_mut().clear();
        wan.put(&f43_pin(0x92), F43_STATIC);
        reap_exclude_dir_ops(&dir, &|_| false, &mut wan.clone());
        assert_eq!(
            wan.proto_of(&f43_pin(0x92)),
            Some(F43_STATIC),
            "the reap deleted a route of another protocol"
        );
        assert!(
            f43_recorded(&dir).is_empty(),
            "the pin is gone, so is its record"
        );
        // The next start neither deletes nor replaces it: the add fails and
        // the IPv6 relay exclude refuses to arm.
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_B, None);
        let mut installed = Vec::new();
        let armed = install_wan_excludes(
            Some(&ledger),
            F43_GW,
            F43_WAN,
            &[f43_relay(0x92)],
            &mut wan.clone(),
            &mut installed,
        );
        assert!(armed.unwrap_err().starts_with("BLOCKED_BY_RELAY_LOOP"));
        assert_eq!(wan.pins(), vec![f43_pin(0x92)]);
        assert_eq!(wan.proto_of(&f43_pin(0x92)), Some(F43_STATIC));
        assert!(f43_recorded(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_untagged_ledger_of_an_earlier_build_is_kept_until_its_pins_are_gone() {
        struct Count<'a> {
            wan: FakeWan,
            deletes: &'a mut Vec<String>,
        }
        impl PinReapOps for Count<'_> {
            fn delete_tagged(&mut self, route: &str) -> bool {
                self.deletes.push(route.to_string());
                self.wan.delete_tagged(route)
            }
            fn untagged_listed(&mut self, route: &str) -> Option<bool> {
                self.wan.untagged_listed(route)
            }
        }
        let dir = f43_dir("untagged");
        let wan = FakeWan::default();
        // An r2 client added this pin without a protocol, then crashed.
        wan.put(&f43_pin(0x93), UNTAGGED_PIN_PROTO);
        let path = dir.join(format!("{EXCLUDE_LEDGER_STEM}.{F43_PID_A}"));
        let text = format!(
            "pid {F43_PID_A}\nboot {}\nstart 7\nroute {}\n",
            f43_boot_id(),
            f43_pin(0x93)
        );
        f43_write_ledger_text(&path, &text);
        let mut deletes = Vec::new();
        reap_exclude_dir_ops(
            &dir,
            &|_| false,
            &mut Count {
                wan: wan.clone(),
                deletes: &mut deletes,
            },
        );
        assert!(
            deletes.is_empty(),
            "an untagged pin was deleted: {deletes:?}"
        );
        assert_eq!(wan.proto_of(&f43_pin(0x93)), Some(UNTAGGED_PIN_PROTO));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        // A start with the same pid neither adopts nor overwrites it.
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let refused = pin_wan_exclude(Some(&ledger), &f43_pin(0x94), &mut wan.clone());
        assert!(refused
            .unwrap_err()
            .starts_with("BLOCKED_BY_EXCLUDE_LEDGER"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(wan.pins(), vec![f43_pin(0x93)]);
        // Once the route is gone (removed by hand, or a reboot), the record goes.
        wan.table.borrow_mut().clear();
        reap_exclude_dir_ops(
            &dir,
            &|_| false,
            &mut Count {
                wan: wan.clone(),
                deletes: &mut deletes,
            },
        );
        assert!(deletes.is_empty());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ledger_names_its_pin_protocol() {
        assert_eq!(
            ledger_schema("pid 1\nproto 242\nroute a\n"),
            LedgerSchema::Tagged
        );
        assert_eq!(ledger_schema("pid 1\nroute a\n"), LedgerSchema::Untagged);
        assert_eq!(
            ledger_schema("pid 1\nproto 99\nroute a\n"),
            LedgerSchema::Unknown
        );
        assert_eq!(
            ledger_schema("pid 1\nproto 242\nproto 99\n"),
            LedgerSchema::Unknown
        );
        let dir = f43_dir("unknown-proto");
        let wan = FakeWan::default();
        let path = dir.join(format!("{EXCLUDE_LEDGER_STEM}.{F43_PID_A}"));
        f43_write_ledger_text(
            &path,
            &format!("pid {F43_PID_A}\nproto 99\nroute {}\n", f43_pin(0x95)),
        );
        reap_exclude_dir_ops(&dir, &|_| false, &mut wan.clone());
        assert!(path.exists(), "a ledger of another scheme was removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn protocol_242_used_by_anything_else_refuses_before_any_pin() {
        let mapped = format!("::ffff:0:0/96 via {F43_GW} dev {F43_WAN}");
        let recorded = vec![f43_pin(0x94), mapped];
        let quiet = vec![(
            "/etc/iproute2/rt_protos".to_string(),
            Some("# Reserved\n0\tunspec\n3\tboot\n186\tbgp\n".to_string()),
        )];
        // `ip` prints a /128 without its length and the mapped range dotted.
        let ours = "2001:db8:41::94 via 2001:db8:1::2 dev wan6 metric 1024 pref medium\n\
                    ::ffff:0.0.0.0/96 via 2001:db8:1::2 dev wan6 metric 1024 pref medium\n";
        assert_eq!(
            exclude_proto_preflight_with(&quiet, Some(ours), &recorded),
            Ok(())
        );
        assert_eq!(exclude_proto_preflight_with(&quiet, Some(""), &[]), Ok(()));
        let own_name = vec![(
            "/etc/iproute2/rt_protos.d/aegis.conf".to_string(),
            Some("0xf2\taegis\n".to_string()),
        )];
        assert_eq!(
            exclude_proto_preflight_with(&own_name, Some(""), &[]),
            Ok(())
        );
        let named = vec![(
            "/etc/iproute2/rt_protos.d/wan.conf".to_string(),
            Some("242 bird-wan\n".to_string()),
        )];
        let hex = vec![(
            "/usr/share/iproute2/rt_protos".to_string(),
            Some("0xF2\tother\n".to_string()),
        )];
        let unreadable = vec![("/etc/iproute2/rt_protos".to_string(), None)];
        let cases: [(&str, &RtProtos, Option<&str>); 9] = [
            ("rt_protos names 242", &named, Some("")),
            ("rt_protos names 0xf2", &hex, Some("")),
            ("unreadable rt_protos", &unreadable, Some("")),
            ("unlistable table", &quiet, None),
            (
                "unrecorded route",
                &quiet,
                Some("2001:db8:41::95 via 2001:db8:1::2 dev wan6 metric 1024\n"),
            ),
            (
                "another device",
                &quiet,
                Some("2001:db8:41::94 via 2001:db8:1::2 dev wan7 metric 1024\n"),
            ),
            (
                "another table",
                &quiet,
                Some("2001:db8:41::94 via 2001:db8:1::2 dev wan6 table 7 metric 1024\n"),
            ),
            (
                "multipath",
                &quiet,
                Some(
                    "2001:db8:41::94 metric 1024\n\tnexthop via 2001:db8:1::2 dev wan6 weight 1\n",
                ),
            ),
            (
                "blackhole",
                &quiet,
                Some("blackhole 2001:db8:41::94 metric 1024\n"),
            ),
        ];
        for (case, rt_protos, listing) in cases {
            let refused = exclude_proto_preflight_with(rt_protos, listing, &recorded);
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|error| error.starts_with("BLOCKED_BY_EXCLUDE_PROTO_COLLISION")),
                "{case}: {refused:?}"
            );
        }
    }

    #[test]
    fn the_purge_uses_the_same_pin_protocols() {
        let purge = include_str!("../../../../scripts/purge-installed-aegis.sh");
        assert!(purge.contains(&format!(
            "\nAEGIS_EXCLUDE_ROUTE_PROTO={EXCLUDE_ROUTE_PROTO}\n"
        )));
        assert!(purge.contains(&format!(
            "\nAEGIS_UNTAGGED_PIN_PROTO={UNTAGGED_PIN_PROTO}\n"
        )));
    }

    #[test]
    fn a_wan_device_name_the_ledger_cannot_record_refuses_the_start() {
        let dir = f43_dir("odd-ifname");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let mut installed = Vec::new();
        let armed = install_wan_excludes(
            Some(&ledger),
            F43_GW,
            "wan+1",
            &[f43_relay(0x10)],
            &mut wan.clone(),
            &mut installed,
        );
        assert!(armed.unwrap_err().starts_with("BLOCKED_BY_EXCLUDE_LEDGER"));
        assert!(wan.pins().is_empty());
        assert!(installed.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ledger_of_this_process_names_its_boot_and_start_and_stays_alive() {
        let dir = f43_dir("own-identity");
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::at(&dir, LedgerOwner::current(), None);
        assert!(pin_wan_exclude(Some(&ledger), &f43_pin(0x61), &mut wan.clone()).unwrap());
        let text = std::fs::read_to_string(
            dir.join(format!("{EXCLUDE_LEDGER_STEM}.{}", std::process::id())),
        )
        .unwrap();
        let owner = ledger_owner(&text).unwrap();
        assert_eq!(owner.pid, std::process::id());
        assert_eq!(owner.boot.as_deref(), Some(f43_boot_id().as_str()));
        assert_eq!(owner.start, Some(f43_proc_start(std::process::id())));
        assert!(startup_owner_alive(&owner));
        reap_exclude_dir_with(&dir, &startup_owner_alive, &mut |route| wan.delete(route));
        assert_eq!(
            wan.pins(),
            vec![f43_pin(0x61)],
            "a live owner keeps its pin"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proc_start_time_counts_fields_after_the_last_parenthesis() {
        let stat = "4242 (we) ird) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 4096 1\n";
        assert_eq!(parse_proc_start_time(stat), Some(987_654));
        assert_eq!(parse_proc_start_time("4242 (short) S 1 2\n"), None);
        assert_eq!(parse_proc_start_time("no parenthesis"), None);
        let own = std::fs::read_to_string("/proc/self/stat").unwrap();
        assert_eq!(
            parse_proc_start_time(&own),
            Some(f43_proc_start(std::process::id()))
        );
        let owner = ledger_owner("pid 5\nboot ../../etc\nstart x\nroute a\n").unwrap();
        assert_eq!(owner, LedgerOwner::pid_only(5));
    }

    #[test]
    fn route_listing_names_the_pin_gateway_on_any_device() {
        let gw = "2001:db8:1::2";
        assert!(route_listing_names_gateway(
            "::ffff:0:0/96 via 2001:db8:1::2 dev wan7 metric 1024 pref medium\n",
            gw
        ));
        assert!(!route_listing_names_gateway("", gw));
        assert!(!route_listing_names_gateway(
            "::ffff:0:0/96 via 2001:db8:1::3 dev wan6 metric 1024\n",
            gw
        ));
    }

    #[test]
    fn a_loose_file_at_this_pids_path_refuses_the_pin() {
        use std::os::unix::fs::PermissionsExt;
        let dir = f43_dir("loose-own");
        let path = dir.join(format!("{EXCLUDE_LEDGER_STEM}.{F43_PID_A}"));
        write_ledger_file(&path, F43_PID_A, &[f43_pin(0x71)]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let wan = FakeWan::default();
        let ledger = ExcludeLedger::in_dir(&dir, F43_PID_A, None);
        let refused = pin_wan_exclude(Some(&ledger), &f43_pin(0x72), &mut wan.clone());
        assert!(refused
            .unwrap_err()
            .starts_with("BLOCKED_BY_EXCLUDE_LEDGER"));
        assert!(wan.pins().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_start_reaps_a_single_file_ledger_from_an_earlier_build() {
        let dir = f43_dir("legacy");
        let wan = FakeWan::default();
        wan.clone().add(&f43_pin(3));
        write_ledger_file(&dir.join(EXCLUDE_LEDGER_STEM), F43_PID_A, &[f43_pin(3)]).unwrap();
        reap_exclude_dir_with(&dir, &|_| false, &mut |route| wan.delete(route));
        assert!(wan.pins().is_empty());
        assert!(!dir.join(EXCLUDE_LEDGER_STEM).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn udp_recovery_key() -> (IpEndpoint, IpEndpoint) {
        (
            IpEndpoint::new(
                IpAddress::Ipv6(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1)),
                5000,
            ),
            IpEndpoint::new(
                IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                443,
            ),
        )
    }

    #[test]
    fn udp_closed_flow_recovery_continuous_traffic_bounds_retries_without_replay() {
        let key = udp_recovery_key();
        let start = Instant::now();
        let mut flows = HashMap::new();
        let mut openings = Vec::new();
        let mut healthy_receiver = None;
        // The first three relay receivers end immediately. A fourth survives
        // while the application sends every 10 ms, without an idle interval.
        for tick in 0..=310 {
            let now = start + Duration::from_millis(tick * 10);
            reap(&mut flows, now, Duration::from_secs(30));
            let payload = (tick as u32).to_be_bytes().to_vec();
            match send_to_existing_udp_flow(&mut flows, &key, payload.clone(), now) {
                ExistingUdpFlowSend::Missing(first) | ExistingUdpFlowSend::Closed(first) => {
                    assert_eq!(
                        first, payload,
                        "only the current unaccepted datagram retries"
                    );
                    openings.push(now);
                    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
                    tx.try_send(first.clone()).unwrap();
                    flows.insert(key, UdpFlow::new(tx, now));
                    if openings.len() <= 3 {
                        // This first payload has already committed to that
                        // receiver; it is never retained for a later attempt.
                        drop(rx);
                    } else {
                        assert_eq!(rx.try_recv().unwrap(), payload);
                        assert!(rx.try_recv().is_err(), "no historical datagrams replayed");
                        healthy_receiver = Some(rx);
                    }
                }
                ExistingUdpFlowSend::RetryCooldown => {
                    let last_open = *openings.last().unwrap();
                    assert_eq!(flows[&key].last_active, last_open);
                    assert_eq!(
                        flows[&key].next_open_at,
                        last_open + UDP_FLOW_RECONNECT_COOLDOWN
                    );
                    assert!(healthy_receiver.is_none());
                }
                ExistingUdpFlowSend::Queued => {
                    assert_eq!(
                        healthy_receiver.as_mut().unwrap().try_recv().unwrap(),
                        payload
                    );
                }
                ExistingUdpFlowSend::QueueFull => panic!("healthy receiver drains every datagram"),
            }
        }
        assert_eq!(openings.len(), 4);
        for (index, opened) in openings.iter().enumerate() {
            assert_eq!(*opened, start + UDP_FLOW_RECONNECT_COOLDOWN * index as u32);
        }
        assert!(healthy_receiver.is_some());
    }

    #[test]
    fn udp_closed_flow_recovery_full_live_queue_keeps_one_session() {
        let key = udp_recovery_key();
        let start = Instant::now();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let original = tx.clone();
        let mut flows = HashMap::from([(key, UdpFlow::new(tx, start))]);
        assert_eq!(
            send_to_existing_udp_flow(&mut flows, &key, vec![1], start),
            ExistingUdpFlowSend::Queued
        );
        for seconds in 1..64 {
            let now = start + Duration::from_secs(seconds);
            assert_eq!(
                send_to_existing_udp_flow(&mut flows, &key, vec![2], now),
                ExistingUdpFlowSend::QueueFull
            );
            reap(&mut flows, now, Duration::from_secs(30));
            assert_eq!(flows.len(), 1);
            assert!(flows[&key].outbound_tx.same_channel(&original));
        }
        assert_eq!(rx.try_recv().unwrap(), vec![1]);
        assert!(rx.try_recv().is_err(), "full-queue datagrams stay dropped");
    }

    #[test]
    fn udp_closed_flow_recovery_receiver_closes_after_sweep_at_cooldown_boundary() {
        let key = udp_recovery_key();
        let start = Instant::now();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let mut flows = HashMap::from([(key, UdpFlow::new(tx, start))]);
        reap(&mut flows, start, Duration::from_secs(30));
        drop(rx);
        let before_retry = start + UDP_FLOW_RECONNECT_COOLDOWN - Duration::from_nanos(1);
        // Even an idle policy shorter than the cooldown cannot bypass it.
        reap(&mut flows, before_retry, Duration::ZERO);
        assert_eq!(
            send_to_existing_udp_flow(&mut flows, &key, vec![1], before_retry),
            ExistingUdpFlowSend::RetryCooldown
        );
        assert_eq!(flows[&key].last_active, start);
        assert_eq!(
            send_to_existing_udp_flow(
                &mut flows,
                &key,
                vec![2],
                start + UDP_FLOW_RECONNECT_COOLDOWN
            ),
            ExistingUdpFlowSend::Closed(vec![2])
        );
        assert!(flows.is_empty());
    }

    #[test]
    fn localhost_bridge_exchanges_bytes_and_half_close_without_blocking_tokio() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Call the production boundary outside any entered Tokio context,
        // exactly as the synchronous TUN worker does.
        let (bridge, listener) = open_localhost_bridge(&runtime).unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut client = tokio::net::TcpStream::from_std(bridge).unwrap();
                let (mut accepted, peer) = listener.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                client.write_all(b"captured request").await.unwrap();
                client.shutdown().await.unwrap();
                let mut request = Vec::new();
                accepted.read_to_end(&mut request).await.unwrap();
                assert_eq!(request, b"captured request");
                accepted.write_all(b"relay response").await.unwrap();
                accepted.shutdown().await.unwrap();
                let mut response = Vec::new();
                client.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"relay response");
                // A second accept has no queued connection and must yield,
                // keeping the same runtime's timer responsive.
                assert!(
                    tokio::time::timeout(Duration::from_millis(10), listener.accept())
                        .await
                        .is_err()
                );
            })
            .await
            .expect("bridge I/O must not block the Tokio runtime");
        });
    }

    #[test]
    fn capture_descriptor_errors_are_terminal_but_idle_reads_are_not() {
        use std::os::fd::AsRawFd;
        let (read, write) = std::os::unix::net::UnixStream::pair().unwrap();
        read.set_nonblocking(true).unwrap();
        let mut inject = VecDeque::new();
        let mut sockets = SocketSet::new(vec![]);
        let mut tcp = HashMap::new();
        let mut udp = HashMap::new();
        assert!(drain_fd(
            read.as_raw_fd(),
            &mut inject,
            &mut sockets,
            &mut tcp,
            &mut udp,
            1,
            0
        )
        .is_ok());
        drop(write);
        assert!(drain_fd(
            read.as_raw_fd(),
            &mut inject,
            &mut sockets,
            &mut tcp,
            &mut udp,
            1,
            0
        )
        .is_err());
        assert!(drain_fd(-1, &mut inject, &mut sockets, &mut tcp, &mut udp, 1, 0).is_err());
        assert!(inject.is_empty());
    }

    fn thread_cpu() -> Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) },
            0
        );
        Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    fn cpu_percent_while_idle(poll_delay: Option<Duration>, hold_session: bool) -> f64 {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        let (tun, _peer) = UnixStream::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        let (bridge, _bridge_peer) = UnixStream::pair().unwrap();
        bridge.set_nonblocking(true).unwrap();
        let bridges = if hold_session {
            vec![bridge.as_raw_fd()]
        } else {
            Vec::new()
        };
        let mut streak = 0u32;
        let wall_start = Instant::now();
        let cpu_start = thread_cpu();
        while wall_start.elapsed() < Duration::from_millis(400) {
            idle_capture_wait(
                tun.as_raw_fd(),
                &bridges,
                -1,
                poll_delay,
                false,
                &mut streak,
            )
            .unwrap();
        }
        let cpu = thread_cpu().saturating_sub(cpu_start);
        cpu.as_secs_f64() / wall_start.elapsed().as_secs_f64() * 100.0
    }

    /// An open capture session with nothing to read must not busy-wait.
    /// The budget is the fixture's own ceiling, not a B-11 soak threshold.
    #[test]
    fn idle_open_session_stays_under_cpu_budget() {
        let pct = cpu_percent_while_idle(Some(Duration::from_secs(30)), true);
        assert!(pct < 20.0, "idle open session used {pct:.1}% of a core");
    }

    /// A zero smoltcp delay with no bytes moved is a livelock, not work.
    #[test]
    fn zero_poll_delay_without_progress_stays_under_cpu_budget() {
        let pct = cpu_percent_while_idle(Some(Duration::ZERO), false);
        assert!(
            pct < 20.0,
            "zero poll delay with no progress used {pct:.1}% of a core"
        );
    }

    /// A frame already waiting on the capture descriptor must not sit out the cap.
    #[test]
    fn readable_capture_returns_without_waiting_out_the_cap() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        let (tun, mut peer) = UnixStream::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        peer.write_all(&[1]).unwrap();
        let mut streak = 0u32;
        let start = Instant::now();
        idle_capture_wait(
            tun.as_raw_fd(),
            &[],
            -1,
            Some(Duration::from_secs(30)),
            false,
            &mut streak,
        )
        .unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(30),
            "readable capture waited {:?}",
            start.elapsed()
        );
    }

    /// A UDP reply already queued on the wake pipe must not sit out the cap,
    /// and the pipe must be drained so the next idle wait actually parks.
    #[test]
    fn reply_wake_returns_without_waiting_out_the_cap() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        let (tun, _peer) = UnixStream::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        let mut pipes = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipes.as_mut_ptr()) }, 0);
        for fd in pipes {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
        }
        poke_capture(pipes[1]);
        let mut streak = 0u32;
        let start = Instant::now();
        idle_capture_wait(
            tun.as_raw_fd(),
            &[],
            pipes[0],
            Some(Duration::from_secs(30)),
            false,
            &mut streak,
        )
        .unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(30),
            "queued reply waited {:?}",
            start.elapsed()
        );
        let start = Instant::now();
        idle_capture_wait(
            tun.as_raw_fd(),
            &[],
            pipes[0],
            Some(Duration::from_secs(30)),
            false,
            &mut streak,
        )
        .unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(40) && elapsed < Duration::from_millis(200),
            "wake byte was not drained, second wait {elapsed:?}"
        );
        unsafe {
            libc::close(pipes[0]);
            libc::close(pipes[1]);
        }
    }

    #[tokio::test]
    #[ignore = "requires isolated Linux network namespace, /dev/net/tun and NET_ADMIN"]
    async fn native_capture_worker_readiness_and_owned_teardown() {
        let mut cfg = TunEngineConfig::new(RelaySettings::default());
        cfg.ifname = "aegis-ready0".to_owned();
        let mut workers = crate::wide_workers::WideWorkers::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        workers
            .start("tun-native", Duration::from_secs(5), move |stop, ready| {
                tx.send(run_tun_engine(cfg, stop, ready)).unwrap();
            })
            .await
            .unwrap();
        let routes = Command::new("ip")
            .args(["-6", "route", "show", "dev", "aegis-ready0"])
            .output()
            .unwrap();
        let routes = String::from_utf8(routes.stdout).unwrap();
        assert!(routes.lines().any(|s| s.starts_with("::/1 ")));
        assert!(routes.lines().any(|s| s.starts_with("8000::/1 ")));
        assert!(
            TunDevice::open("aegis-ready0").is_err(),
            "second worker cannot attach to the first one's TUN"
        );
        drop(workers);
        let stats = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(stats.clean_teardown);
        assert!(!Command::new("ip")
            .args(["link", "show", "dev", "aegis-ready0"])
            .status()
            .unwrap()
            .success());
    }

    /// An in-memory IP device for the promotion tests: it serves staged
    /// frames and records every frame smoltcp transmits.
    #[derive(Default)]
    struct FrameDevice {
        rx: VecDeque<Vec<u8>>,
        tx: Vec<Vec<u8>>,
    }
    struct FrameRx(Vec<u8>);
    struct FrameTx<'a>(&'a mut Vec<Vec<u8>>);
    impl Device for FrameDevice {
        type RxToken<'a>
            = FrameRx
        where
            Self: 'a;
        type TxToken<'a>
            = FrameTx<'a>
        where
            Self: 'a;
        fn receive(&mut self, _: SmolInstant) -> Option<(FrameRx, FrameTx<'_>)> {
            let frame = self.rx.pop_front()?;
            Some((FrameRx(frame), FrameTx(&mut self.tx)))
        }
        fn transmit(&mut self, _: SmolInstant) -> Option<FrameTx<'_>> {
            Some(FrameTx(&mut self.tx))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = TUN_MTU;
            caps.checksum = smoltcp::phy::ChecksumCapabilities::ignored();
            caps
        }
    }
    impl RxToken for FrameRx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }
    impl TxToken for FrameTx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut frame = vec![0u8; len];
            let result = f(&mut frame);
            self.0.push(frame);
            result
        }
    }

    const PROMOTION_APP: Ipv6Address = Ipv6Address::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 0x99);

    /// An IPv6 TCP segment from the app's `src_port` to `dst`:443.
    fn app_segment(
        src_port: u16,
        dst: Ipv6Address,
        control: smoltcp::wire::TcpControl,
        seq: u32,
        ack: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        use smoltcp::wire::{IpProtocol, Ipv6Packet, Ipv6Repr, TcpPacket, TcpRepr, TcpSeqNumber};
        let tcp = TcpRepr {
            src_port,
            dst_port: 443,
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack.map(|ack| TcpSeqNumber(ack as i32)),
            window_len: 64240,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip = Ipv6Repr {
            src_addr: PROMOTION_APP,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut frame = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
        ip.emit(&mut Ipv6Packet::new_unchecked(&mut frame));
        let (_, segment) = frame.split_at_mut(ip.buffer_len());
        tcp.emit(
            &mut TcpPacket::new_unchecked(segment),
            &IpAddress::Ipv6(PROMOTION_APP),
            &IpAddress::Ipv6(dst),
            &smoltcp::phy::ChecksumCapabilities::ignored(),
        );
        frame
    }

    /// (SYN, ACK, sequence number) of every segment smoltcp sent to the
    /// app's `app_port` since the last call.
    fn sent_to_app(dev: &mut FrameDevice, app_port: u16) -> Vec<(bool, bool, u32)> {
        use smoltcp::wire::{Ipv6Packet, TcpPacket};
        dev.tx
            .drain(..)
            .filter_map(|frame| {
                let ip = Ipv6Packet::new_checked(&frame[..]).ok()?;
                let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
                (tcp.dst_port() == app_port)
                    .then(|| (tcp.syn(), tcp.ack(), tcp.seq_number().0 as u32))
            })
            .collect()
    }

    /// Every byte readable now from a bridge's far end (none at EOF).
    fn readable_now(stream: &mut std::net::TcpStream) -> Vec<u8> {
        use std::io::Read;
        let mut bytes = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => bytes.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("bridge read: {error}"),
            }
        }
        bytes
    }

    /// The engine loop's TCP half on an any-ip interface, port 443: arm the
    /// listeners (drain_fd), poll, promote, pump and replenish. Every relay
    /// bridge it opens is a localhost pair whose far end is recorded with
    /// the destination it was opened for.
    struct Promotion {
        iface: Interface,
        dev: FrameDevice,
        sockets: SocketSet<'static>,
        listeners: HashMap<u16, Vec<SocketHandle>>,
        flows: HashMap<SocketHandle, TcpFlow>,
        stats: TunEngineStats,
        now_ms: i64,
        opened: Vec<(IpEndpoint, std::net::TcpStream)>,
    }

    impl Promotion {
        fn new() -> Self {
            let anchor = Ipv6Address::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 1);
            let mut dev = FrameDevice::default();
            let mut config = Config::new(HardwareAddress::Ip);
            config.random_seed = 0xae61_5c10;
            let mut iface = Interface::new(config, &mut dev, SmolInstant::from_millis(0));
            iface.set_any_ip(true);
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(anchor), 128));
            });
            let _ = iface.routes_mut().add_default_ipv6_route(anchor);
            Self {
                iface,
                dev,
                sockets: SocketSet::new(vec![]),
                listeners: HashMap::new(),
                flows: HashMap::new(),
                stats: TunEngineStats::default(),
                now_ms: 0,
                opened: Vec::new(),
            }
        }

        fn step(&mut self) {
            self.now_ms += 10;
            ensure_tcp_listeners(&mut self.sockets, &mut self.listeners, 443);
            let _ = self.iface.poll(
                SmolInstant::from_millis(self.now_ms),
                &mut self.dev,
                &mut self.sockets,
            );
            let opened = &mut self.opened;
            promote_tcp_flows_with(
                &mut self.sockets,
                &mut self.listeners,
                &mut self.flows,
                DEFAULT_MAX_FLOWS,
                &mut self.stats,
                None,
                &mut |orig_dst| {
                    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
                        .map_err(|error| error.to_string())?;
                    let near = std::net::TcpStream::connect(listener.local_addr().unwrap())
                        .map_err(|error| error.to_string())?;
                    let (far, _) = listener.accept().map_err(|error| error.to_string())?;
                    near.set_nonblocking(true).unwrap();
                    far.set_nonblocking(true).unwrap();
                    opened.push((orig_dst, far));
                    Ok(near)
                },
            );
            pump_tcp_flows(&mut self.sockets, &mut self.flows, &mut self.stats);
            replenish_listeners(&mut self.sockets, &mut self.listeners);
        }
    }

    /// The rc=35 class on the Linux IPv6 TUN path (the shared engine's
    /// 8755aff5, same smoltcp 0.12 mechanism): an app answered with a SYN-ACK
    /// resets its connect at the SYN-ACK's ack number (a happy-eyeballs
    /// loser, or the kernel's answer to a SYN-ACK it no longer expects),
    /// which returns the promoted socket to LISTEN with its tuple cleared.
    /// The port's next SYN, to another destination, must get its own relay
    /// bridge, and the abandoned destination must receive none of its bytes.
    /// With a gap (one engine pass between them) or back to back (one poll).
    fn next_syn_after_a_reset_syn_received(back_to_back: bool) {
        use smoltcp::wire::TcpControl;
        const ISN: u32 = 7_000;
        let a = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
        let b = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 8);
        let mut engine = Promotion::new();

        engine
            .dev
            .rx
            .push_back(app_segment(41_000, a, TcpControl::Syn, ISN, None, &[]));
        engine.step();
        assert!(
            sent_to_app(&mut engine.dev, 41_000)
                .iter()
                .any(|&(syn, ack, _)| syn && ack),
            "the SYN to A is answered"
        );
        engine.dev.rx.push_back(app_segment(
            41_000,
            a,
            TcpControl::Rst,
            ISN.wrapping_add(1),
            None,
            &[],
        ));
        let mut flows_after_reset = None;
        if !back_to_back {
            engine.step();
            flows_after_reset = Some(engine.flows.len());
        }
        engine
            .dev
            .rx
            .push_back(app_segment(41_001, b, TcpControl::Syn, ISN, None, &[]));
        engine.step();
        let (_, _, server_isn) = sent_to_app(&mut engine.dev, 41_001)
            .into_iter()
            .find(|&(syn, ack, _)| syn && ack)
            .expect("the SYN to B is answered");
        engine.dev.rx.push_back(app_segment(
            41_001,
            b,
            TcpControl::Psh,
            ISN.wrapping_add(1),
            Some(server_isn.wrapping_add(1)),
            b"hello",
        ));
        let mut relayed = Vec::new();
        for _ in 0..50 {
            engine.step();
            if let Some((_, far)) = engine.opened.get_mut(1) {
                relayed.extend(readable_now(far));
            }
            if relayed.len() >= 5 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let to_a = readable_now(&mut engine.opened[0].1);
        assert!(
            to_a.is_empty(),
            "the abandoned destination A received {:?}",
            String::from_utf8_lossy(&to_a)
        );
        let destinations: Vec<IpAddress> = engine.opened.iter().map(|(dst, _)| dst.addr).collect();
        assert_eq!(
            destinations,
            [IpAddress::Ipv6(a), IpAddress::Ipv6(b)],
            "B's connection gets its own relay bridge"
        );
        assert!(engine.opened.iter().all(|(dst, _)| dst.port == 443));
        assert_eq!(relayed, b"hello", "B's bytes reach B's bridge");
        assert_eq!(engine.stats.tcp_flows_opened, 2);
        if let Some(flows) = flows_after_reset {
            assert_eq!(flows, 0, "the reset connection's flow ends at once");
        }
        assert_eq!(engine.flows.len(), 1, "B's flow is the only flow");
    }

    #[test]
    fn rst_in_syn_received_never_splices_the_next_syn_into_the_old_flow() {
        next_syn_after_a_reset_syn_received(false);
    }

    #[test]
    fn rst_and_the_next_syn_back_to_back_never_splice_into_the_old_flow() {
        next_syn_after_a_reset_syn_received(true);
    }

    #[test]
    fn config_defaults_are_failclosed_safe() {
        let cfg = TunEngineConfig::new(RelaySettings::default());
        assert_eq!(cfg.ifname, "aegis-tun0");
        assert_eq!(cfg.max_flows, DEFAULT_MAX_FLOWS);
        // Anchor must be an AEGIS ULA, never a global address.
        assert_eq!(
            cfg.anchor,
            Ipv6Address::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 1)
        );
        assert!(cfg.relay_excludes.is_empty());
    }

    #[test]
    fn parse_default_gw_dev_extracts_gateway_and_device() {
        let text = "default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n";
        assert_eq!(
            parse_default_gw_dev(text),
            Some(("fe80::1".to_string(), "eth0".to_string()))
        );
    }

    #[test]
    fn parse_default_gw_dev_none_when_no_default() {
        let text = "fd00:ae61::/64 dev aegis-tun0 metric 100\n";
        assert_eq!(parse_default_gw_dev(text), None);
    }

    #[test]
    fn parse_default_gw_dev_handles_reordered_tokens() {
        // dev before via still parses.
        let text = "default dev eth0 via 2001:db8::1 metric 100\n";
        assert_eq!(
            parse_default_gw_dev(text),
            Some(("2001:db8::1".to_string(), "eth0".to_string()))
        );
    }

    /// The core production mechanism, proven WITHOUT root or a real TUN: with
    /// `set_any_ip(true)` + a default route via the OWNED anchor, a smoltcp
    /// interface accepts a TCP SYN to an ARBITRARY (unowned) IPv6 destination, and
    /// the listening socket recovers that original destination via
    /// `local_endpoint()`. This is exactly what lets the engine relay any IPv6
    /// target instead of a single fixed `/128`.
    #[test]
    fn any_ip_accepts_arbitrary_dst_and_recovers_original_destination() {
        use smoltcp::iface::{Config, Interface, SocketSet};
        use smoltcp::phy::{
            ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
        };
        use smoltcp::socket::tcp;
        use smoltcp::time::Instant as SmolInstant;
        use smoltcp::wire::{
            HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv6Address, Ipv6Packet, Ipv6Repr,
            TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
        };
        use std::collections::VecDeque;

        // Minimal in-memory IP device: serves one staged frame, sinks TX.
        struct Mock {
            rx: VecDeque<Vec<u8>>,
        }
        struct MRx {
            buf: Vec<u8>,
        }
        struct MTx;
        impl Device for Mock {
            type RxToken<'a>
                = MRx
            where
                Self: 'a;
            type TxToken<'a>
                = MTx
            where
                Self: 'a;
            fn receive(&mut self, _t: SmolInstant) -> Option<(MRx, MTx)> {
                self.rx.pop_front().map(|buf| (MRx { buf }, MTx))
            }
            fn transmit(&mut self, _t: SmolInstant) -> Option<MTx> {
                Some(MTx)
            }
            fn capabilities(&self) -> DeviceCapabilities {
                let mut c = DeviceCapabilities::default();
                c.medium = Medium::Ip;
                c.max_transmission_unit = 1500;
                c.checksum = ChecksumCapabilities::ignored();
                c
            }
        }
        impl RxToken for MRx {
            fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
                f(&self.buf)
            }
        }
        impl TxToken for MTx {
            fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                let mut b = vec![0u8; len];
                f(&mut b)
            }
        }

        let anchor = Ipv6Address::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 1);
        let src = Ipv6Address::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 0x99);
        // Arbitrary destination NOT owned by the interface — the whole point.
        let dst = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0xdead, 0xbeef);

        // Build a bare IPv6 TCP SYN to (dst, 80).
        let tcp_repr = TcpRepr {
            src_port: 40001,
            dst_port: 80,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1000),
            ack_number: None,
            window_len: 64240,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv6Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut frame = vec![0u8; ip_repr.buffer_len() + ip_repr.payload_len];
        {
            let mut ippkt = Ipv6Packet::new_unchecked(&mut frame);
            ip_repr.emit(&mut ippkt);
        }
        {
            let (hdr, payload) = frame.split_at_mut(ip_repr.buffer_len());
            let _ = hdr;
            let mut tcppkt = TcpPacket::new_unchecked(payload);
            tcp_repr.emit(
                &mut tcppkt,
                &IpAddress::Ipv6(src),
                &IpAddress::Ipv6(dst),
                &ChecksumCapabilities::ignored(),
            );
        }

        let mut dev = Mock {
            rx: VecDeque::from(vec![frame]),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 1;
        let mut iface = Interface::new(config, &mut dev, SmolInstant::now());
        iface.set_any_ip(true);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv6(anchor), 128));
        });
        // Default route via the OWNED anchor — the key that arms any-ip accept.
        let _ = iface.routes_mut().add_default_ipv6_route(anchor);

        let mut sockets = SocketSet::new(vec![]);
        let sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let h = sockets.add(sock);
        // Port-only listen (addr unspecified) so it accepts any destination.
        sockets.get_mut::<tcp::Socket>(h).listen(80).unwrap();

        for _ in 0..4 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        }

        let s = sockets.get_mut::<tcp::Socket>(h);
        assert!(
            s.is_active(),
            "any-ip SYN to an unowned destination must be accepted"
        );
        let local = s
            .local_endpoint()
            .expect("accepted flow must record its original destination tuple");
        assert_eq!(
            local.addr,
            IpAddress::Ipv6(dst),
            "recovered original dst must equal the arbitrary captured destination"
        );
        assert_eq!(local.port, 80);
    }
}
