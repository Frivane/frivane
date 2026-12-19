//! Dual-stack packet engine, reusing the Linux transparent TCP/UDP relay path
//! and its lossless backpressure/half-close pump. OS policy lives outside it.
#[path = "../ingress/wide/ip_tunnel/fragments.rs"]
mod fragments;
#[cfg(test)]
#[path = "tcp_accept_tests.rs"]
mod tcp_accept_tests;
#[path = "tcp_capacity.rs"]
mod tcp_capacity;
use super::dns::{self as dns_preview, lease_target_host, FakeIpMap};
use super::services::{EngineEvent as RuntimeEventCode, RelayServices};
use super::{
    linux_nfqueue::{decode_packet, DecodedPacket},
    tcp_stream_pump::TcpStreamPump,
    udp_slots,
};
use aegis_core::{
    tunnel_policy::{ANCHOR_V4, ANCHOR_V6},
    RelaySettings,
};
use serde_json::json;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
const LISTENERS_PER_PORT: usize = 4;
const MAX_PORTS: usize = 128;
const TCP_SOCK_BUF: usize = 32 * 1024;
// 32 KiB is below 65_535, so smoltcp does not negotiate window scaling.
const _: () = assert!(TCP_SOCK_BUF <= 65_535);
// Android: 128 flows, two sockets each, 32 KiB in each direction.
const _: () = assert!(256 * 2 * TCP_SOCK_BUF == 16 * 1024 * 1024);
/// How long the Android session keeps an idle app TCP flow.
/// Public so the client binary's lab stand passes the same value.
pub const ANDROID_FLOW_IDLE: Duration =
    Duration::from_millis(aegis_core::secure_channel::default_tcp_idle_ms());
/// UDP, including a DNS query from a fresh source port, keeps the pre-P5
/// minute. A five-minute hold filled the 128-slot table and dropped DNS.
pub const ANDROID_UDP_IDLE: Duration = Duration::from_secs(60);
/// After every query on a resolver socket has been answered, the empty slot
/// may linger this long. An unanswered query (`pending > 0`) keeps the slot
/// until the ordinary UDP idle, so a relay round trip slower than this still
/// delivers. The answer path drops the slot as soon as `pending` hits zero.
pub const RESOLVER_SLOT_IDLE: Duration = Duration::from_secs(2);

pub(crate) fn udp_idle_budget(tcp_idle: Duration) -> Duration {
    tcp_idle.min(ANDROID_UDP_IDLE)
}

/// After the last packet, byte or flow change the engine keeps its 1 ms pass
/// this long, so a reply to a recent request is not held by an idle wait.
pub(crate) const ENGINE_HOT: Duration = Duration::from_secs(2);

/// What the engine moved so far. A change since the previous pass is work.
type Activity = (u64, u64, u64, u64, u64, u64, usize, usize);

fn activity(stats: &TunnelStats, tcp_flows: usize, udp_flows: usize) -> Activity {
    (
        stats.packets_received,
        stats.packets_sent,
        stats.tcp_egress_bytes,
        stats.udp_egress_bytes,
        stats.tcp_flows_opened,
        stats.udp_sessions_opened,
        tcp_flows,
        udp_flows,
    )
}

/// Flows plus the listeners waiting for them. Android passes 128 flows, so
/// the budget is 256 sockets.
pub(crate) fn tcp_socket_budget(max_flows: usize) -> usize {
    max_flows.saturating_mul(2)
}

const MAX_PACKET_QUEUE: usize = 512;
/// Packets one engine pass takes from the device before it polls the stack.
const PASS_PACKETS: usize = 256;
/// The engine's synthetic IPv4 pool. 198.19.0.0/16 holds the tunnel's own
/// addresses and anchors and is never given out. There is no synthetic IPv6
/// range: AAAA queries are relayed (real answers, carried as numeric
/// targets); an IPv4-mapped IPv6 destination of this pool is the same
/// binding as its IPv4 address (`lease_target_host`).
const FAKE_IP_POOL: &str = "198.18.0.0/16";
/// The TTL of the engine's A answers.
pub const FAKE_IP_ANSWER_TTL_SECS: u32 = 60;
/// How long an answered address must be unused (no DNS answer, no flow, no
/// queued reply) before it may be given to another name, and then only when
/// the pool has no address left that was never given out. B-06 build 37
/// endurance: the engine had forgotten answers 60 s after them while macOS's
/// resolver served them for longer (its unicast cache keeps an answer past
/// its TTL; a 60 s answer was used 67.6 s after it arrived), and
/// applications keep the addresses getaddrinfo gave them on their own clocks
/// (about a minute in common browsers). An hour leaves every one of those far
/// behind and still recycles a pool that heavy use fills (65,533 names).
pub const FAKE_IP_RECYCLE_IDLE: Duration = Duration::from_secs(3600);
const _: () = assert!(FAKE_IP_RECYCLE_IDLE.as_secs() >= 60 * FAKE_IP_ANSWER_TTL_SECS as u64);

include!("engine_dns_tests.rs");

pub use crate::packet_engine_io::{PacketIo, TunnelStats};
include!("phy_body.rs");
struct TcpFlow {
    handle: SocketHandle,
    bridge: std::net::TcpStream,
    relay: tokio::task::AbortHandle,
    last_active: tokio::time::Instant,
    pump: TcpStreamPump,
    /// The connection this flow was promoted for: its original destination
    /// and the app's endpoint.
    local: IpEndpoint,
    remote: Option<IpEndpoint>,
    #[cfg(test)]
    last_state: tcp::State,
}

#[cfg(test)]
fn trace_test_tcp(direction: &str, packet: &[u8]) {
    use super::linux_nfqueue::{decode_tcp, DecodedTcp};
    if let Ok(decoded) = decode_tcp(packet) {
        let flags = match decoded {
            DecodedTcp::V4(tcp) => tcp.tcp_flags,
            DecodedTcp::V6(tcp) => tcp.tcp_flags,
        };
        if flags & 7 != 0 || packet.len() > 1500 {
            eprintln!("native TCP {direction}: bytes={} {decoded:?}", packet.len());
        }
    }
}
struct UdpReply {
    port: u16,
    src: IpEndpoint,
    orig_dst: IpAddress,
    resp: Vec<u8>,
    generation: u64,
}
struct UdpFlow {
    outbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    last_active: Instant,
    job: tokio::task::JoinHandle<()>,
    generation: u64,
    /// Resolver queries queued on this socket that do not have an answer yet.
    pending: u32,
    resolver: bool,
}
impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.job.abort();
    }
}
/// UDP flows by the app's endpoint and the original destination.
type UdpFlows = HashMap<(IpEndpoint, IpEndpoint), UdpFlow>;

/// UDP flows that hold a relay session of their own.
fn relayed_udp(flows: &UdpFlows) -> usize {
    flows.values().filter(|flow| !flow.resolver).count()
}

/// Close the relayed UDP flow `udp_slots::quietest` chooses, if any.
fn close_quiet_udp(flows: &mut UdpFlows) -> bool {
    let silent = flows
        .iter()
        .filter(|(_, flow)| !flow.resolver)
        .map(|(key, flow)| (*key, flow.last_active.elapsed()));
    udp_slots::quietest(silent).is_some_and(|key| flows.remove(&key).is_some())
}

#[derive(Clone)]
struct Dns {
    services: Arc<dyn RelayServices>,
    map: Arc<FakeIpMap>,
    upstream: std::net::SocketAddr,
}
impl Dns {
    fn local_answer(&self, request: &[u8], source: std::net::IpAddr) -> bool {
        dns_preview::question_type(request)
            .is_none_or(|q| q == 1 || (q == 28 && self.services.dns_ipv4_only(source)))
    }

    fn filter_answer(
        &self,
        request: &[u8],
        response: Vec<u8>,
        source: std::net::IpAddr,
    ) -> Vec<u8> {
        if !self.services.dns_ipv4_only(source) {
            return response;
        }
        // Removing an RR in-place can invalidate compression pointers in
        // otherwise opaque RDATA. If ANY, CNAME or additional glue contains
        // AAAA, or an HTTPS/SVCB record carries an ipv6hint (or cannot be
        // shown not to), return NODATA for the complete question instead.
        // Never rewrite a signed/opaque RRset or forward an IPv6 address to
        // an IPv4 client. An ipv4hint on its own is kept.
        fn skip_name(bytes: &[u8], mut at: usize) -> Option<usize> {
            loop {
                let n = *bytes.get(at)?;
                at += 1;
                match n {
                    0 => return Some(at),
                    1..=63 => {
                        at += usize::from(n);
                        bytes.get(..at)?;
                    }
                    192..=255 => {
                        bytes.get(at)?;
                        return Some(at + 1);
                    }
                    _ => return None,
                }
            }
        }
        /// RFC 9460: priority, target name, then SvcParams. Key 6 is ipv6hint.
        /// `None` means the RDATA is not a readable parameter list.
        fn svcb_carries_ipv6hint(rdata: &[u8]) -> Option<bool> {
            if rdata.len() < 2 {
                return None;
            }
            let mut at = skip_name(rdata, 2)?;
            while at < rdata.len() {
                if rdata.len() - at < 4 {
                    return None;
                }
                let key = u16::from_be_bytes([rdata[at], rdata[at + 1]]);
                let len = usize::from(u16::from_be_bytes([rdata[at + 2], rdata[at + 3]]));
                at += 4;
                if rdata.len() - at < len {
                    return None;
                }
                if key == 6 {
                    return Some(true);
                }
                at += len;
            }
            Some(false)
        }
        let contains_aaaa = || -> Option<bool> {
            let word = |at| {
                Some(u16::from_be_bytes([
                    *response.get(at)?,
                    *response.get(at + 1)?,
                ]))
            };
            let mut at = skip_name(&response, 12)?.checked_add(4)?;
            let count = usize::from(word(6)?) + usize::from(word(8)?) + usize::from(word(10)?);
            for _ in 0..count {
                let fixed = skip_name(&response, at)?;
                let kind = word(fixed)?;
                let size = usize::from(word(fixed + 8)?);
                let rdata_at = fixed.checked_add(10)?;
                at = rdata_at.checked_add(size)?;
                response.get(..at)?;
                if kind == 28 {
                    return Some(true);
                }
                if (kind == 64 || kind == 65)
                    && svcb_carries_ipv6hint(&response[rdata_at..at]) != Some(false)
                {
                    return Some(true);
                }
            }
            Some(false)
        };
        match contains_aaaa() {
            Some(false) => response,
            Some(true) => dns_preview::dns_error_response(request, 0),
            None => dns_preview::dns_error_response(request, 2),
        }
    }

    fn is_resolver(&self, target: IpEndpoint) -> bool {
        target.port == 53
            && (target.addr == IpAddress::from(ANCHOR_V4)
                || target.addr == IpAddress::from(ANCHOR_V6))
    }
    async fn answer(
        &self,
        settings: &RelaySettings,
        request: &[u8],
        source: std::net::IpAddr,
    ) -> Vec<u8> {
        if self.local_answer(request, source) {
            return dns_preview::build_response_with_sink(
                request,
                &self.map,
                FAKE_IP_ANSWER_TTL_SECS,
                &*self.services,
            );
        }
        let response = self
            .services
            .udp_once(
                settings,
                crate::relay_runtime_types::ConnectTarget {
                    host: self.upstream.ip().to_string(),
                    port: self.upstream.port(),
                },
                request,
            )
            .await
            .ok()
            .filter(|r| aegis_core::dns_response::is_valid_relay_response(request, r))
            .unwrap_or_else(|| dns_preview::dns_error_response(request, 2));
        self.filter_answer(request, response, source)
    }
}

// Connect and authenticate both halves before exposing them to the asynchronous
// relay task. A competing localhost connection can never become this bridge.
fn stream_pair() -> io::Result<(std::net::TcpStream, std::net::TcpStream)> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let client = std::net::TcpStream::connect(listener.local_addr()?)?;
    let expected = client.local_addr()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match listener.accept() {
            Ok((server, peer)) if peer == expected => {
                client.set_nonblocking(true)?;
                server.set_nonblocking(true)?;
                return Ok((client, server));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
            Err(e) => return Err(e),
        }
        if Instant::now() > deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}

/// The fake-IP map of every engine this process runs. An engine run ends with
/// its session (a lost carrier, a re-pin, a rebuild) while the tunnel's DNS
/// settings, the system resolver's cache and every application's cached
/// answers stay: a map of its own would give the next run's first answers
/// the very addresses those caches still hold for other names. The map is
/// bounded by its pool.
fn engine_fake_ips() -> io::Result<Arc<FakeIpMap>> {
    static MAP: std::sync::OnceLock<Arc<FakeIpMap>> = std::sync::OnceLock::new();
    if let Some(map) = MAP.get() {
        return Ok(map.clone());
    }
    // A new process starts its never-used addresses at a random offset, so
    // an earlier process's first answers are not the first given out again.
    let map = FakeIpMap::new(FAKE_IP_POOL, FAKE_IP_RECYCLE_IDLE)
        .map_err(io::Error::other)?
        .starting_at(rand::random());
    Ok(MAP.get_or_init(|| Arc::new(map)).clone())
}

#[allow(clippy::too_many_arguments)]
pub fn run_ready_with_services(
    device: &mut impl PacketIo,
    settings: RelaySettings,
    services: Arc<dyn RelayServices>,
    stop: Arc<AtomicBool>,
    max_flows: usize,
    idle: Duration,
    mtu: usize,
    dns_upstream: std::net::SocketAddr,
    ready: impl FnOnce(),
) -> io::Result<TunnelStats> {
    run_ready_with_fake_ips(
        device,
        settings,
        services,
        stop,
        max_flows,
        idle,
        mtu,
        dns_upstream,
        engine_fake_ips()?,
        ready,
    )
}

/// `run_ready_with_services` over the fake-IP map `fake_ips`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_ready_with_fake_ips(
    device: &mut impl PacketIo,
    settings: RelaySettings,
    services: Arc<dyn RelayServices>,
    stop: Arc<AtomicBool>,
    max_flows: usize,
    idle: Duration,
    mtu: usize,
    dns_upstream: std::net::SocketAddr,
    fake_ips: Arc<FakeIpMap>,
    ready: impl FnOnce(),
) -> io::Result<TunnelStats> {
    if max_flows == 0 || max_flows > 512 || !(1280..=1500).contains(&mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid tunnel limits",
        ));
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut phy = Phy {
        input: VecDeque::new(),
        output: VecDeque::new(),
        mtu,
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, &mut phy, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addresses| {
        addresses.push(IpCidr::new(ANCHOR_V4.into(), 32)).unwrap();
        addresses.push(IpCidr::new(ANCHOR_V6.into(), 128)).unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(ANCHOR_V4)
        .unwrap();
    iface
        .routes_mut()
        .add_default_ipv6_route(ANCHOR_V6)
        .unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_listeners = HashMap::new();
    let mut tcp_flows = HashMap::new();
    let mut resets = tcp_capacity::Resets::default();
    let mut udp_ports = HashMap::new();
    let mut udp_flows = HashMap::new();
    let (udp_tx, udp_rx) = std::sync::mpsc::sync_channel(256);
    let settings = Arc::new(settings);
    let mut stats = TunnelStats::default();
    let mut sweep = Instant::now();
    let dns = Dns {
        services,
        map: fake_ips,
        upstream: dns_upstream,
    };
    let mut fragments = fragments::Fragments::default();
    let idle_wait = device.idle_wait();
    let mut last_work = Instant::now();
    let mut seen = activity(&stats, tcp_flows.len(), udp_flows.len());
    ready();
    while !stop.load(Ordering::Acquire) {
        for _ in 0..PASS_PACKETS {
            let Some(packet) = device.receive()? else {
                break;
            };
            stats.packets_received += 1;
            #[cfg(test)]
            trace_test_tcp("receive", &packet);
            let packet = match fragments.accept(&packet) {
                Ok(Some(packet)) => packet,
                Ok(None) => continue,
                Err(_) => {
                    stats.packets_dropped += 1;
                    continue;
                }
            };
            // The decoder rejects malformed/fragmented frames rather than
            // accidentally creating a target from unchecked packet offsets.
            let Ok(decoded) = decode_packet(&packet) else {
                stats.packets_dropped += 1;
                continue;
            };
            let port = decoded.dst_port();
            if port == 0 {
                stats.packets_dropped += 1;
                continue;
            }
            match decoded {
                DecodedPacket::Tcp(_) => {
                    let room = tcp_socket_budget(max_flows)
                        .saturating_sub(resets.len())
                        .saturating_sub(tcp_flows.len() + tcp_flows_pending(&tcp_listeners));
                    if room > 0 {
                        ensure_tcp_listeners(&mut sockets, &mut tcp_listeners, port, room);
                    }
                }
                DecodedPacket::Udp(_) => ensure_udp_socket(&mut sockets, &mut udp_ports, port),
            }
            if phy.input.len() < MAX_PACKET_QUEUE {
                phy.input.push_back(packet);
            } else {
                stats.packets_dropped += 1;
            }
        }
        iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
        promote_tcp_flows(
            &mut sockets,
            &mut tcp_listeners,
            &mut tcp_flows,
            &mut resets,
            &mut udp_flows,
            &rt,
            &settings,
            max_flows,
            &mut stats,
            &dns,
        );
        let (moved, relay_full) = pump_tcp_flows(&mut sockets, &mut tcp_flows, &mut stats);
        if moved {
            device.bridge_moved();
        }
        if relay_full {
            device.bridge_full();
        }
        service_udp(
            &mut sockets,
            &udp_ports,
            &mut udp_flows,
            &rt,
            &settings,
            &udp_tx,
            max_flows,
            tcp_flows.len(),
            &mut stats,
            &dns,
        );
        inject_udp_replies(
            device,
            &udp_rx,
            &mut stats,
            mtu,
            &mut udp_flows,
            &*dns.services,
        )?;
        resets.reap(&mut sockets);
        replenish_listeners(
            &mut sockets,
            &mut tcp_listeners,
            &tcp_flows,
            max_flows,
            resets.len(),
        );
        // Poll once more after data is queued; otherwise a quiet application
        // should not have to produce another packet to receive its response.
        flush_egress(&mut iface, &mut phy, &mut sockets);
        while let Some(packet) = phy.output.pop_front() {
            #[cfg(test)]
            trace_test_tcp("send", &packet);
            match device.send(&packet) {
                Ok(()) => stats.packets_sent += 1,
                Err(error)
                    if error.raw_os_error() == Some(111)
                        || error.kind() == io::ErrorKind::WouldBlock =>
                {
                    stats.packets_dropped += 1;
                }
                Err(error) => return Err(error),
            }
        }
        if sweep.elapsed() >= Duration::from_secs(1) {
            reap(&mut udp_flows, udp_idle_budget(idle));
            udp_ports.retain(|port, handle| {
                if udp_flows.keys().any(|(_, dst)| dst.port == *port) {
                    true
                } else {
                    sockets.remove(*handle);
                    false
                }
            });
            tcp_listeners.retain(|port, pool| {
                if tcp_flows.values().any(|flow| {
                    sockets
                        .get::<tcp::Socket>(flow.handle)
                        .local_endpoint()
                        .is_some_and(|dst| dst.port == *port)
                }) {
                    true
                } else {
                    for handle in pool.drain(..) {
                        sockets.remove(handle);
                    }
                    false
                }
            });
            for flow in tcp_flows.values() {
                if flow.last_active.elapsed() > idle {
                    sockets.get_mut::<tcp::Socket>(flow.handle).abort();
                }
            }
            sweep = Instant::now();
        }
        let now_seen = activity(&stats, tcp_flows.len(), udp_flows.len());
        if now_seen != seen {
            seen = now_seen;
            last_work = Instant::now();
        }
        match idle_wait {
            // A quiet tunnel waits on the device and the relay bridges instead
            // of waking a thousand times a second. Packets from apps and TCP
            // bytes from the relay still end the wait at once.
            Some(longest) if last_work.elapsed() >= ENGINE_HOT => {
                let bridges: Vec<&std::net::TcpStream> =
                    tcp_flows.values().map(|flow| &flow.bridge).collect();
                device.wait(longest.max(Duration::from_millis(1)), &bridges);
            }
            // One bounded wait per iteration (1 ms, as before); a device with
            // a readiness event (aegis-tun) wakes early when the host sends.
            _ => device.wait_readable(Duration::from_millis(1))?,
        }
    }
    Ok(stats)
}
/// Upper bound on polls in one flush. One flow can queue a 32 KiB buffer,
/// about 27 segments at MTU 1280; the device queue stops at
/// `MAX_PACKET_QUEUE` packets either way.
const EGRESS_ROUNDS: usize = 64;

/// Send what the sockets have queued, after the pump filled them. smoltcp 0.12
/// emits at most one segment per socket per `Interface::poll`, so a single
/// poll held a download flow to two segments per engine pass (about 15 Mbit/s
/// on the lab tun at any RTT). Poll until nothing more leaves.
fn flush_egress(
    iface: &mut Interface,
    device: &mut (impl Device + ?Sized),
    sockets: &mut SocketSet<'_>,
) {
    for _ in 0..EGRESS_ROUNDS {
        if matches!(
            iface.poll(SmolInstant::now(), device, sockets),
            smoltcp::iface::PollResult::None
        ) {
            break;
        }
    }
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
    room: usize,
) {
    if room == 0 || (!tcp_listeners.contains_key(&port) && tcp_listeners.len() >= MAX_PORTS) {
        return;
    }
    let pool = tcp_listeners.entry(port).or_default();
    let mut added = 0;
    while pool.len() < LISTENERS_PER_PORT && added < room {
        match new_tcp_listener(sockets, port) {
            Some(h) => {
                pool.push(h);
                added += 1;
            }
            None => break,
        }
    }
}

fn ensure_udp_socket(
    sockets: &mut SocketSet,
    udp_ports: &mut HashMap<u16, SocketHandle>,
    port: u16,
) {
    if udp_ports.contains_key(&port) || udp_ports.len() >= MAX_PORTS {
        return;
    }
    // One socket takes every flow of its port, and is emptied once a pass: a
    // page's DNS questions arrive in one, and 16 places lost the rest.
    let rx = udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; PASS_PACKETS],
        vec![0u8; 65_535],
    );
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
    resets: &mut tcp_capacity::Resets,
    udp_flows: &mut UdpFlows,
    rt: &tokio::runtime::Runtime,
    settings: &Arc<RelaySettings>,
    max_flows: usize,
    stats: &mut TunnelStats,
    dns: &Dns,
) {
    // Promote the instant a listener leaves Listen — i.e. it caught a SYN and now
    // has a recorded (orig_dst, src) tuple, even if still mid-handshake
    // (SynReceived). Waiting for may_send()/Established would race
    // replenish_listeners, which evicts non-Listen sockets from the pool and would
    // orphan the connection (established + ACKing but never relayed).
    //
    // A RST in SYN-RECEIVED (an app that gave up its connect before the
    // SYN-ACK arrived) returns a smoltcp socket to LISTEN with its tuple
    // cleared, where it accepts the port's next SYN for ANY destination.
    // Such a socket no longer carries the connection its flow was promoted
    // for: end that flow (dropping its bridge ends its relay work) and
    // return the socket to its port's listeners, so a connection it has
    // accepted since is promoted below, to its own destination.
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
        if tcp_flows.len() >= max_flows && !resets.evict_idle(sockets, tcp_flows) {
            resets.abort(sockets, handle);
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
        // A new connection takes the place of a silent UDP flow. With none to
        // close it still goes ahead: the relay decides.
        while relayed_udp(udp_flows) > udp_slots::udp_share(tcp_flows.len() + 1)
            && close_quiet_udp(udp_flows)
        {}
        match open_relay_bridge(rt, settings, orig_dst, src.map(|s| s.addr.into()), dns) {
            Ok((bridge, relay)) => {
                stats.tcp_flows_opened += 1;
                dns.services.emit(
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
                        relay,
                        last_active: tokio::time::Instant::now(),
                        pump: TcpStreamPump::default(),
                        local: orig_dst,
                        remote: src,
                        #[cfg(test)]
                        last_state: tcp::State::Listen,
                    },
                );
            }
            Err(e) => {
                #[cfg(target_os = "android")]
                crate::android_session::diagnostic(&format!("bridge {e}"));
                #[cfg(test)]
                eprintln!("native tunnel bridge construction failed: {e}");
                // Relay bridge could not be opened: drop the flow (fail-closed).
                dns.services.emit(
                    "warn",
                    RuntimeEventCode::WideNfqueueBackendError,
                    "wide tun engine tcp relay bridge failed (fail-closed)",
                    json!({ "orig_dst": orig_dst.to_string(), "error": e }),
                );
                resets.abort(sockets, handle);
            }
        }
    }
}

/// Open a localhost bridge and spawn the relay tunnel carrying it to `orig_dst`.
fn open_relay_bridge(
    rt: &tokio::runtime::Runtime,
    settings: &Arc<RelaySettings>,
    orig_dst: IpEndpoint,
    source: Option<std::net::IpAddr>,
    dns: &Dns,
) -> Result<(std::net::TcpStream, tokio::task::AbortHandle), String> {
    let (bridge, server) = stream_pair().map_err(|e| e.to_string())?;
    // Windows: relay data in the bridge ends the engine's wait at once.
    #[cfg(windows)]
    aegis_core::windows_tunnel::bridge_wake::watch(&bridge);
    let settings = settings.clone();
    let port = orig_dst.port;
    let resolver = dns.is_resolver(orig_dst);
    let (host, lease) = if resolver {
        (String::new(), None)
    } else {
        lease_target_host(
            std::net::SocketAddr::new(orig_dst.addr.into(), port),
            Some(&dns.map),
        )
        .map_err(|e| e.to_string())?
    };
    let dns = dns.clone();
    let relay = rt.spawn(async move {
        let _lease = lease;
        if let Ok(mut stream) = tokio::net::TcpStream::from_std(server) {
            if resolver {
                // DNS policy needs the actual accepted peer, never a guessed
                // local source. Non-DNS relay construction is unchanged.
                let Some(source) = source else {
                    return;
                };
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                loop {
                    let work = async {
                        let length = stream.read_u16().await?;
                        if length < 12 {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        let mut request = vec![0; length as usize];
                        stream.read_exact(&mut request).await?;
                        let response = if dns.local_answer(&request, source) {
                            dns.answer(&settings, &request, source).await
                        } else {
                            // TCP DNS preserves framing and large replies through
                            // the same authenticated stream transport as web traffic.
                            let (local, remote) = stream_pair()?;
                            let mut local = tokio::net::TcpStream::from_std(local)?;
                            let remote = tokio::net::TcpStream::from_std(remote)?;
                            let relay = settings.clone();
                            let upstream = dns.upstream;
                            let services = dns.services.clone();
                            let task = tokio::spawn(async move {
                                let _ = services
                                    .tcp(remote, &relay, upstream.ip().to_string(), upstream.port())
                                    .await;
                            });
                            let result = async {
                                local.write_u16(length).await?;
                                local.write_all(&request).await?;
                                let n = local.read_u16().await?;
                                let mut r = vec![0; n as usize];
                                local.read_exact(&mut r).await?;
                                if !aegis_core::dns_response::is_valid_relay_response(&request, &r)
                                {
                                    return Err(io::ErrorKind::InvalidData.into());
                                }
                                Ok::<_, io::Error>(r)
                            }
                            .await;
                            task.abort();
                            dns.filter_answer(&request, result?, source)
                        };
                        stream.write_u16(response.len() as u16).await?;
                        stream.write_all(&response).await?;
                        Ok::<_, io::Error>(())
                    };
                    if !matches!(
                        tokio::time::timeout(Duration::from_secs(30), work).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
            } else {
                let result = dns.services.tcp(stream, &settings, host, port).await;
                #[cfg(target_os = "android")]
                if let Err(error) = &result {
                    let text = format!("{error:#}").replace('\n', " ");
                    let text = if text.len() > 160 {
                        &text[..160]
                    } else {
                        text.as_str()
                    };
                    crate::android_session::diagnostic(&format!("relay {text}"));
                }
                #[cfg(test)]
                if let Err(error) = &result {
                    eprintln!("native tunnel test relay bridge failed: {error:#}");
                }
                let _ = result.is_err();
            }
        }
    });
    Ok((bridge, relay.abort_handle()))
}

/// Pump bytes between each smoltcp TCP socket and its localhost relay bridge.
/// Returns whether any flow moved bytes to or from its relay bridge.
/// Returns whether bytes moved between a flow and its bridge, and whether a
/// flow holds bytes its bridge refused (the relay has not made room yet).
fn pump_tcp_flows(
    sockets: &mut SocketSet,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    stats: &mut TunnelStats,
) -> (bool, bool) {
    let mut closed: Vec<SocketHandle> = Vec::new();
    let mut moved = false;
    let mut relay_full = false;
    for flow in tcp_flows.values_mut() {
        let s = sockets.get_mut::<tcp::Socket>(flow.handle);
        #[cfg(test)]
        if s.state() != flow.last_state {
            eprintln!(
                "native TCP state {:?}: {:?} -> {:?}, recv={}, send={}",
                flow.handle,
                flow.last_state,
                s.state(),
                s.recv_queue(),
                s.send_queue()
            );
            flow.last_state = s.state();
        }
        // A previous poll delivered the final ACK/RST. Do not remove a newly
        // closed socket before smoltcp can drain queued response bytes and FIN.
        if TcpStreamPump::removable(s) {
            closed.push(flow.handle);
            continue;
        }
        match flow.pump.pump(s, &mut flow.bridge) {
            Ok(progress) => {
                stats.tcp_egress_bytes += progress.to_client as u64;
                if progress.to_client > 0 || progress.to_relay > 0 {
                    flow.last_active = tokio::time::Instant::now();
                    moved = true;
                }
                relay_full |= progress.relay_full;
                if progress.shutdown_relay_write
                    && flow.bridge.shutdown(std::net::Shutdown::Write).is_err()
                {
                    s.abort();
                }
            }
            // Leave the aborted socket until the next interface poll emits RST.
            Err(_error) => {
                #[cfg(test)]
                eprintln!(
                    "native tunnel test pump failed: {:?}, state={:?}, recv={}, send={}",
                    _error,
                    s.state(),
                    s.recv_queue(),
                    s.send_queue()
                );
                s.abort();
            }
        }
    }
    for h in closed {
        if let Some(_flow) = tcp_flows.remove(&h) {
            let s = sockets.get_mut::<tcp::Socket>(h);
            s.close();
            sockets.remove(h);
        }
    }
    (moved, relay_full)
}

/// Capture UDP datagrams and route each into a PERSISTENT per-flow MASQUE
/// CONNECT-UDP session (one QUIC session per `(src, dst)`, reused for every
/// datagram — so multi-datagram UDP like QUIC/HTTP3 works, not only single-shot
/// DNS). New flows lazily spawn the session; responses return over `udp_tx`.
#[allow(clippy::too_many_arguments)]
fn service_udp(
    sockets: &mut SocketSet,
    udp_ports: &HashMap<u16, SocketHandle>,
    udp_flows: &mut UdpFlows,
    rt: &tokio::runtime::Runtime,
    settings: &Arc<RelaySettings>,
    udp_tx: &std::sync::mpsc::SyncSender<UdpReply>,
    max_flows: usize,
    tcp_open: usize,
    stats: &mut TunnelStats,
    dns: &Dns,
) {
    for (&port, &handle) in udp_ports.iter() {
        loop {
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
            if udp_flows
                .get(&key)
                .is_some_and(|f| f.outbound_tx.is_closed())
            {
                udp_flows.remove(&key);
            }
            // Existing flow: feed the datagram into its persistent session.
            if let Some(flow) = udp_flows.get_mut(&key) {
                flow.last_active = Instant::now();
                if flow.resolver {
                    if flow.outbound_tx.try_send(payload).is_ok() {
                        flow.pending = flow.pending.saturating_add(1);
                    }
                } else {
                    let _ = flow.outbound_tx.try_send(payload);
                }
                continue;
            }
            // New flow: past the UDP share of the relay sessions it takes the
            // place of a silent one; a question to the built-in resolver needs
            // no such session. At capacity -> drop (fail-closed), never native.
            let resolver = dns.is_resolver(key.1);
            if !resolver
                && (udp_flows.len() >= max_flows
                    || relayed_udp(udp_flows) >= udp_slots::udp_share(tcp_open))
                && !close_quiet_udp(udp_flows)
            {
                continue;
            }
            if udp_flows.len() >= max_flows {
                continue;
            }
            // Spawn ONE persistent MASQUE CONNECT-UDP session for this flow. A
            // forwarder tags each response with this flow's (src, dst) and hands it
            // to the poll loop for smoltcp injection.
            let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
            let (in_tx, mut in_rx) =
                tokio::sync::mpsc::channel::<crate::relay_runtime_types::UdpPacket>(8);
            let reply_tx = udp_tx.clone();
            let generation = rand::random();
            rt.spawn(async move {
                while let Some(pkt) = in_rx.recv().await {
                    if reply_tx
                        .try_send(UdpReply {
                            port,
                            src,
                            orig_dst: orig_dst_ip,
                            resp: pkt.payload,
                            generation,
                        })
                        .is_err()
                    {
                        break;
                    }
                    // Windows: the reply ends the engine's wait at once.
                    #[cfg(windows)]
                    aegis_core::windows_tunnel::bridge_wake::signal();
                }
            });
            let settings = settings.clone();
            let queued_first = out_tx.try_send(payload).is_ok();
            let (host, lease) = if resolver {
                (String::new(), None)
            } else {
                match lease_target_host(
                    std::net::SocketAddr::new(orig_dst_ip.into(), port),
                    Some(&dns.map),
                ) {
                    Ok(value) => value,
                    Err(_) => continue,
                }
            };
            let task_dns = dns.clone();
            let job = rt.spawn(async move {
                let _lease = lease;
                // Fail-closed: a failed/ended session just stops; no native egress.
                if resolver {
                    while let Some(request) = out_rx.recv().await {
                        let payload = task_dns.answer(&settings, &request, src.addr.into()).await;
                        let packet = crate::relay_runtime_types::UdpPacket {
                            target: crate::relay_runtime_types::ConnectTarget {
                                host: orig_dst_ip.to_string(),
                                port,
                            },
                            payload,
                        };
                        if in_tx.send(packet).await.is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = task_dns
                        .services
                        .udp_flow(&settings, &host, port, out_rx, in_tx)
                        .await;
                }
            });
            udp_flows.insert(
                key,
                UdpFlow {
                    outbound_tx: out_tx,
                    last_active: Instant::now(),
                    job,
                    generation,
                    pending: u32::from(resolver && queued_first),
                    resolver,
                },
            );
            stats.udp_sessions_opened += 1;
            dns.services.emit(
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
    device: &mut impl PacketIo,
    udp_rx: &std::sync::mpsc::Receiver<UdpReply>,
    stats: &mut TunnelStats,
    mtu: usize,
    flows: &mut UdpFlows,
    services: &dyn RelayServices,
) -> io::Result<()> {
    while let Ok(reply) = udp_rx.try_recv() {
        let key = (reply.src, IpEndpoint::new(reply.orig_dst, reply.port));
        let resolver = reply.port == 53
            && (reply.orig_dst == IpAddress::from(ANCHOR_V4)
                || reply.orig_dst == IpAddress::from(ANCHOR_V6));
        {
            let Some(flow) = flows
                .get_mut(&key)
                .filter(|flow| flow.generation == reply.generation)
            else {
                continue;
            };
            flow.last_active = Instant::now();
        }
        let packets = fragments::udp_packets(
            reply.orig_dst.into(),
            reply.port,
            reply.src.addr.into(),
            reply.src.port,
            &reply.resp,
            mtu,
        )?;
        let mut sent = true;
        for packet in packets {
            match device.send(&packet) {
                Ok(()) => stats.packets_sent += 1,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(111) =>
                {
                    sent = false;
                    stats.packets_dropped += 1;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if sent {
            stats.udp_egress_bytes += reply.resp.len() as u64;
            // Drop the resolver slot only after every queued query has an
            // answer. The first answer used to abort the job while glibc's
            // second query was still in the channel.
            if resolver {
                let finished = flows.get_mut(&key).is_some_and(|flow| {
                    flow.pending = flow.pending.saturating_sub(1);
                    flow.pending == 0
                });
                if finished {
                    flows.remove(&key);
                }
            }
            services.emit(
                "info",
                RuntimeEventCode::Ipv6UdpResponseDelivered,
                "wide tun engine ipv6 udp response delivered (bidirectional)",
                json!({ "src": reply.src.to_string(), "response_len": reply.resp.len() }),
            );
        }
    }
    Ok(())
}

/// Top up each port's listener pool so re-armed listeners are ready for the next
/// connection to that port.
fn replenish_listeners(
    sockets: &mut SocketSet,
    tcp_listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    tcp_flows: &HashMap<SocketHandle, TcpFlow>,
    max_flows: usize,
    resetting: usize,
) {
    let ports: Vec<u16> = tcp_listeners.keys().copied().collect();
    for port in ports {
        // Drop any listener that died (e.g. was reset) before topping up.
        if let Some(pool) = tcp_listeners.get_mut(&port) {
            pool.retain(|&h| {
                let live = matches!(
                    sockets.get_mut::<tcp::Socket>(h).state(),
                    tcp::State::Listen
                );
                if !live {
                    sockets.remove(h);
                }
                live
            });
        }
        let room = tcp_socket_budget(max_flows)
            .saturating_sub(tcp_flows.len() + resetting + tcp_flows_pending(tcp_listeners));
        ensure_tcp_listeners(sockets, tcp_listeners, port, room);
    }
}

/// Reap idle UDP flows (TCP flows reap themselves on close). Dropping a `UdpFlow`
/// drops its `outbound_tx`, which closes the session's `outbound_rx` and ends the
/// persistent MASQUE QUIC session cleanly.
fn reap(udp_flows: &mut UdpFlows, idle_timeout: Duration) {
    let now = Instant::now();
    udp_flows.retain(|_, flow| {
        // 2 s only when nothing is waiting. `idle_timeout` is already the
        // UDP budget, capped at 60 s by the caller.
        let limit = if flow.resolver && flow.pending == 0 {
            RESOLVER_SLOT_IDLE.min(idle_timeout)
        } else {
            idle_timeout
        };
        now.duration_since(flow.last_active) < limit
    });
}

#[cfg(test)]
#[path = "engine_fake_ip_tests.rs"]
mod fake_ip_tests;

#[cfg(test)]
#[path = "engine_bridge_moved_tests.rs"]
mod bridge_moved_tests;
#[cfg(test)]
#[path = "engine_idle_wait_tests.rs"]
mod idle_wait_tests;
#[cfg(test)]
#[path = "engine_tick_upload_tests.rs"]
mod tick_upload_tests;
