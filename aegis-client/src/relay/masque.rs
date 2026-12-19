use super::{
    format_authority_host, local_session_pre_open_aborted, policy, transport_authority_for_host,
};
use crate::runtime_event_stream as runtime_jsonl;
use crate::runtime_events::RuntimeEventCode;
use crate::socks5::{self, ConnectTarget, UdpAssociateSourcePolicy, UdpPacket};
use aegis_client::relay_session_control::UdpSessionControl;
use aegis_core::tunnel::{open_tunnel_response, seal_tunnel_request, TunnelRequest, TunnelStatus};
use aegis_core::{build_connect_udp_path, RelaySettings};
use anyhow::Context;
use bytes::{Buf, Bytes};
use h3::error::{
    Code as H3Code, ConnectionError as H3ConnectionError, StreamError as H3StreamError,
};
use h3::ext::Protocol;
use h3_datagram::datagram_handler::HandleDatagramsExt;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant;

#[cfg(test)]
#[path = "masque_association_tests.rs"]
mod association_tests;

const MAX_ASSOCIATE_TARGETS: usize = 128;
/// Uplink datagrams queued for one target generation.
const ASSOCIATE_TARGET_QUEUE: usize = 256;
/// Queued, not yet consumed uplink bytes of one target. With the target cap
/// this bounds an association's uplink heap (128 x 512 KiB) even when every
/// flow stalls; a datagram over the cap is dropped like one to a full queue.
const ASSOCIATE_TARGET_QUEUED_BYTES: usize = 512 * 1024;
/// Downlink datagrams awaiting delivery to the application.
const ASSOCIATE_DOWNLINK_QUEUE: usize = 256;
/// Bound on joining the flows' aborted connection tasks after the
/// association's own target tasks are joined.
const ASSOCIATE_WORKER_JOIN: Duration = Duration::from_secs(2);
/// Bound on waiting for the flows' closed QUIC endpoints to drain. Longer
/// drains finish on their own and are reported, never stall shutdown.
const ASSOCIATE_ENDPOINT_DRAIN: Duration = Duration::from_millis(250);

/// Process-wide count of associations whose peer port was chosen by the
/// first admitted datagram because the SOCKS request declared no port.
static ZERO_DECLARATION_LATCHES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
pub(crate) fn zero_declaration_latch_total() -> u64 {
    ZERO_DECLARATION_LATCHES.load(std::sync::atomic::Ordering::Relaxed)
}
const ASSOCIATE_FLOW_IDLE: Duration = Duration::from_secs(60);
const ASSOCIATE_SWEEP: Duration = Duration::from_secs(1);

struct AssociateFlowEntry {
    generation: u64,
    sender: mpsc::Sender<QueuedDatagram>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    last_activity: Instant,
    abort: tokio::task::AbortHandle,
}

/// One uplink datagram and its charge against its target's queued-byte cap.
/// The charge is released when the flow takes the payload or it is dropped.
struct QueuedDatagram {
    payload: Vec<u8>,
    charge: QueueCharge,
}

struct QueueCharge {
    bytes: usize,
    queued: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for QueueCharge {
    fn drop(&mut self) {
        self.queued
            .fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

type AssociateFlowFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>>;
/// Runs one target flow over its uplink receiver and downlink sender.
type AssociateFlowRunner =
    Box<dyn FnOnce(mpsc::Receiver<Vec<u8>>, mpsc::Sender<UdpPacket>) -> AssociateFlowFuture + Send>;

fn relay_associate_flow(settings: RelaySettings, target: ConnectTarget) -> AssociateFlowRunner {
    Box::new(
        move |mut uplink: mpsc::Receiver<Vec<u8>>,
              downlink: mpsc::Sender<UdpPacket>|
              -> AssociateFlowFuture {
            Box::pin(async move {
                super::run_relay_udp_associate_flow(settings, target, &mut uplink, &downlink).await
            })
        },
    )
}

struct TaggedAssociateDownlink {
    generation: u64,
    packet: UdpPacket,
}

enum AssociateQueueResult {
    Queued,
    Full,
    Closed,
}

fn queue_associate_payload(
    entry: &mut AssociateFlowEntry,
    payload: Vec<u8>,
) -> AssociateQueueResult {
    let bytes = payload.len();
    let charged = entry.queued_bytes.fetch_update(
        std::sync::atomic::Ordering::AcqRel,
        std::sync::atomic::Ordering::Acquire,
        |queued| {
            queued
                .checked_add(bytes)
                .filter(|total| *total <= ASSOCIATE_TARGET_QUEUED_BYTES)
        },
    );
    if charged.is_err() {
        // A stalled flow keeps its bytes; this datagram is ordinary UDP loss.
        return AssociateQueueResult::Full;
    }
    let datagram = QueuedDatagram {
        payload,
        charge: QueueCharge {
            bytes,
            queued: Arc::clone(&entry.queued_bytes),
        },
    };
    // A refused datagram drops here and releases its charge.
    match entry.sender.try_send(datagram) {
        Ok(()) => {
            entry.last_activity = Instant::now();
            AssociateQueueResult::Queued
        }
        Err(mpsc::error::TrySendError::Full(_)) => AssociateQueueResult::Full,
        Err(mpsc::error::TrySendError::Closed(_)) => AssociateQueueResult::Closed,
    }
}

/// Hand one charged datagram to the flow and release its charge. False when
/// the association closed this queue.
fn forward_queued_uplink(
    permit: mpsc::Permit<'_, Vec<u8>>,
    queued: Option<QueuedDatagram>,
) -> bool {
    match queued {
        Some(QueuedDatagram { payload, charge }) => {
            permit.send(payload);
            drop(charge);
            true
        }
        None => false,
    }
}

/// One target generation. The flow takes one uplink datagram at a time (its
/// charge is released then); the rest stay charged in `queued`. Downlinks are
/// tagged with this generation so the dispatcher can refuse a late one after
/// the target was retired or replaced.
async fn run_associate_target(
    target: ConnectTarget,
    generation: u64,
    mut queued: mpsc::Receiver<QueuedDatagram>,
    incoming: mpsc::Sender<TaggedAssociateDownlink>,
    flow: AssociateFlowRunner,
) -> (ConnectTarget, u64, anyhow::Result<()>) {
    let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(1);
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<UdpPacket>(1);
    let mut uplink_tx = Some(uplink_tx);
    let flow_result = {
        let flow = flow(uplink_rx, downlink_tx);
        tokio::pin!(flow);
        loop {
            tokio::select! {
                result = &mut flow => break result,
                packet = downlink_rx.recv() => {
                    let Some(packet) = packet else {
                        break Err(anyhow::anyhow!("target downlink closed before flow"));
                    };
                    if incoming
                        .send(TaggedAssociateDownlink { generation, packet })
                        .await
                        .is_err()
                    {
                        break Err(anyhow::anyhow!("association downlink closed"));
                    }
                }
                // The send happens inside the branch, so no permit borrowing
                // `uplink_tx` outlives it. Cancelling releases the permit and
                // leaves a queued datagram in place (receive is cancel-safe).
                closed = async {
                    match uplink_tx.as_ref() {
                        Some(sender) => match sender.reserve().await {
                            Ok(permit) => !forward_queued_uplink(permit, queued.recv().await),
                            Err(_) => true,
                        },
                        None => std::future::pending().await,
                    }
                } => {
                    // The association retired this queue, or the flow stopped
                    // reading: close the flow's uplink, keep its downlink.
                    if closed {
                        uplink_tx = None;
                        queued.close();
                    }
                }
            }
        }
    };
    drop(uplink_tx);
    // Nothing more reaches a finished flow; let the dispatcher retire it.
    queued.close();
    let forward_result = async {
        while let Some(packet) = downlink_rx.recv().await {
            incoming
                .send(TaggedAssociateDownlink { generation, packet })
                .await
                .map_err(|_| anyhow::anyhow!("association downlink closed"))?;
        }
        anyhow::Ok(())
    }
    .await;
    let result = flow_result.and(forward_result).map_err(|error| {
        anyhow::Error::new(super::UdpAssociateTunnelFailure {
            target: target.host.clone(),
            port: target.port,
            message: format!("{error:#}"),
        })
    });
    (target, generation, result)
}

fn accept_associate_downlink(
    tunnels: &mut HashMap<ConnectTarget, AssociateFlowEntry>,
    downlink: TaggedAssociateDownlink,
) -> Option<UdpPacket> {
    let entry = tunnels.get_mut(&downlink.packet.target)?;
    if entry.generation != downlink.generation {
        return None;
    }
    entry.last_activity = Instant::now();
    Some(downlink.packet)
}

pub(super) fn masque_transport_authority(
    settings: &RelaySettings,
) -> anyhow::Result<super::RelayTransportAuthority> {
    anyhow::ensure!(
        settings.outer_geneva.is_none(),
        "selected relay Geneva forbids the unsupported QUIC outer carrier"
    );
    let authority_host = settings
        .masque_server_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| settings.server_name.clone());
    transport_authority_for_host(&authority_host, "masque_server_name")
}

fn benign_h3_stream_close(err: &anyhow::Error) -> bool {
    if super::benign_io_close(err) {
        return true;
    }
    err.chain().any(|cause| {
        if let Some(stream_err) = cause.downcast_ref::<H3StreamError>() {
            return stream_err.is_h3_no_error()
                || matches!(
                    stream_err,
                    H3StreamError::RemoteClosing
                        | H3StreamError::RemoteTerminate {
                            code: H3Code::H3_NO_ERROR
                        }
                );
        }
        if let Some(conn_err) = cause.downcast_ref::<H3ConnectionError>() {
            return conn_err.is_h3_no_error();
        }
        false
    })
}

fn emit_udp_datagram_stage(
    stage: &'static str,
    settings: &RelaySettings,
    target: &ConnectTarget,
    payload_len: usize,
) {
    let masque_server = settings
        .masque_server
        .as_deref()
        .unwrap_or(settings.server.as_str());
    let masque_server_name = masque_transport_authority(settings)
        .map(|authority| authority.authority_host)
        .unwrap_or_else(|_| settings.server_name.clone());
    tracing::info!(
        event_code = RuntimeEventCode::RelayUdpDatagramStage.as_str(),
        stage = stage,
        target = %target.host,
        port = target.port,
        relay_server = %masque_server,
        relay_server_name = %masque_server_name,
        masque_server = %masque_server,
        masque_server_name = %masque_server_name,
        payload_len = payload_len,
        "relay udp datagram stage"
    );
    runtime_jsonl::emit(
        "info",
        RuntimeEventCode::RelayUdpDatagramStage,
        "relay udp datagram stage",
        json!({
            "stage": stage,
            "target": target.host,
            "port": target.port,
            "relay_server": masque_server,
            "relay_server_name": masque_server_name,
            "masque_server": masque_server,
            "masque_server_name": masque_server_name,
            "payload_len": payload_len
        }),
    );
}

#[cfg(test)]
fn apply_chrome_quic_transport(transport: &mut quinn::TransportConfig) {
    apply_chrome_quic_transport_for(transport, aegis_chrome_profile::chrome_stable());
}

fn apply_chrome_quic_transport_for(
    transport: &mut quinn::TransportConfig,
    profile: &aegis_chrome_profile::ChromeProfile,
) {
    // `max_idle_timeout` is applied by `masque_transport_config`: the profile
    // value, never above the operator maximum. This function only copies the
    // flow-control limits.
    let params = &profile.quic.transport;
    if !params.apply {
        return;
    }
    let varint = |value: u64| quinn::VarInt::from_u64(value).ok();
    if let Some(value) = params.initial_max_data.and_then(varint) {
        transport.receive_window(value);
    }
    if let Some(value) = params.initial_max_stream_data.and_then(varint) {
        transport.stream_receive_window(value);
    }
    if let Some(value) = params.initial_max_streams_bidi.and_then(varint) {
        transport.max_concurrent_bidi_streams(value);
    }
    if let Some(value) = params.initial_max_streams_uni.and_then(varint) {
        transport.max_concurrent_uni_streams(value);
    }
}

/// Idle timeout advertised in the QUIC Initial.
///
/// `operator_ms` is `relay.masque_max_idle_timeout_ms`: zero disables the
/// timeout, and any smaller positive value is a ceiling. `profile_ms` is set
/// when the Chrome profile applies and names `max_idle_timeout_ms`. That
/// profile value is advertised, and it is never raised to a larger operator
/// maximum. With no profile value the operator maximum is advertised as-is.
pub(super) fn advertised_idle_millis(operator_ms: u64, profile_ms: Option<u64>) -> Option<u64> {
    let operator = (operator_ms > 0).then_some(operator_ms);
    match (profile_ms.filter(|value| *value > 0), operator) {
        (_, None) => None,
        (Some(profile), Some(ceiling)) => Some(profile.min(ceiling)),
        (None, Some(ceiling)) => Some(ceiling),
    }
}

pub(super) fn chrome_profile_idle_millis(
    profile: &aegis_chrome_profile::ChromeProfile,
) -> Option<u64> {
    let params = &profile.quic.transport;
    if !params.apply {
        return None;
    }
    params.max_idle_timeout_ms
}

pub(super) fn masque_transport_config(
    settings: &RelaySettings,
    keep_alive_override_ms: Option<u64>,
) -> anyhow::Result<Arc<quinn::TransportConfig>> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    // A per-session soft-wire keep-alive replaces
    // settings.masque_keep_alive_interval_ms. Either value must stay strictly
    // below the idle timeout actually advertised: the Chrome profile, never
    // above relay.masque_max_idle_timeout_ms. Zero on that operator field
    // disables the timeout, and the profile does not turn it back on.
    let configured_keep_alive_ms = keep_alive_override_ms
        .filter(|&value| value > 0)
        .unwrap_or(settings.masque_keep_alive_interval_ms);
    let keep_alive =
        (configured_keep_alive_ms > 0).then(|| Duration::from_millis(configured_keep_alive_ms));
    let idle_timeout = advertised_idle_millis(
        settings.masque_max_idle_timeout_ms,
        chrome_profile_idle_millis(profile),
    )
    .map(Duration::from_millis);
    if let (Some(keep_alive), Some(idle_timeout)) = (keep_alive, idle_timeout) {
        anyhow::ensure!(
            keep_alive < idle_timeout,
            "relay.masque_keep_alive_interval_ms must be smaller than the QUIC idle timeout (Chrome profile, capped by relay.masque_max_idle_timeout_ms)"
        );
    }

    let mut transport = quinn::TransportConfig::default();
    apply_chrome_quic_transport_for(&mut transport, profile);
    transport.keep_alive_interval(keep_alive);
    transport.max_idle_timeout(
        idle_timeout
            .map(|timeout| timeout.try_into())
            .transpose()
            .context("convert relay.masque_max_idle_timeout_ms to quinn idle timeout")?,
    );
    Ok(Arc::new(transport))
}

/// Close the per-session QUIC endpoint before waiting for its runtime to go
/// idle. Every MASQUE call creates a dedicated endpoint, so closing it cannot
/// affect another flow. Waiting without closing is a deadlock when QUIC
/// keepalives are enabled: the client task stays alive and the relay keeps one
/// connection permit (and one UDP socket) forever.
async fn close_masque_endpoint(endpoint: &quinn::Endpoint) {
    endpoint.close(quinn::VarInt::from_u32(0), b"session complete");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}

/// Every attempt owns a dedicated endpoint. Async cleanup is not polled when
/// its caller is cancelled; closing from Drop also covers failed opening.
pub(super) struct CloseEndpointOnDrop(pub(super) quinn::Endpoint);

impl Drop for CloseEndpointOnDrop {
    fn drop(&mut self) {
        self.0.close(quinn::VarInt::from_u32(0), b"session ended");
        // Inside a UDP association the closed endpoint's driver is joined
        // (idle) by the association before it reports shutdown.
        super::association_workers::adopt_closed_endpoint(&self.0);
    }
}

/// The wildcard bind address of a QUIC client socket for `server_addr`.
///
/// On Darwin, IPv4 egress and an IPv6 wildcard client can be allocated the
/// same UDP port. The egress socket can then steal replies from an already
/// established QUIC connection. Use the peer's namespace for exclusive
/// ephemeral allocation, including egress sockets opened after this client.
/// Every relay QUIC client socket, MASQUE and enrolled, binds this address.
pub(super) fn quic_client_bind_addr(server_addr: SocketAddr) -> SocketAddr {
    match server_addr {
        SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    }
}

/// The MASQUE endpoint follows the QUIC ClientHello it carries. Signed MASQUE
/// uses the same measured endpoint recipe as enrolled QUIC, validated before a
/// socket is bound. An unsigned session whose hello is the Chrome QUIC config
/// (`chrome_like_experimental`, the configuration default, in a
/// `chrome-like-quic` build) is shaped by the stable profile, and that
/// config's transport rewrite refuses a source CID the recipe contradicts:
/// Quinn's default 8-byte CID would fail `connect` before any Initial. It
/// therefore gets the stable recipe too. An explicit rustls backend, or a
/// build without `chrome-like-quic`, keeps Quinn's default endpoint. When the
/// unsigned Chrome config cannot be built and the session falls back to
/// rustls, the recipe endpoint stays; a zero-length client CID is valid for
/// the one connection each MASQUE endpoint carries.
pub(super) fn masque_endpoint_config_for_settings(
    settings: &RelaySettings,
) -> anyhow::Result<Option<quinn::EndpointConfig>> {
    // A signed selection is validated first; it requires the Chrome hello.
    super::masque_crypto::signed_chrome_quic_required(settings)?;
    let chrome_hello = cfg!(feature = "chrome-like-quic")
        && settings.tls_backend == aegis_core::RelayTlsBackend::ChromeLikeExperimental;
    if !chrome_hello {
        return Ok(None);
    }
    aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config_for_selection(
        settings.browser_profile_id.as_deref(),
    )
    .map(Some)
}

/// Trace-level handshake counters for the flow timing: a first Initial lost
/// before the wire shows as a lost packet and one PTO of extra time.
fn mark_quic_handshake_stats(conn: &quinn::Connection) {
    let stats = conn.stats();
    crate::flow_timing::mark("relay_quic_connected", "", 0);
    crate::flow_timing::mark(
        "relay_quic_stats",
        "udp_tx_datagrams",
        stats.udp_tx.datagrams,
    );
    crate::flow_timing::mark("relay_quic_stats", "sent_packets", stats.path.sent_packets);
    crate::flow_timing::mark("relay_quic_stats", "lost_packets", stats.path.lost_packets);
    crate::flow_timing::mark(
        "relay_quic_stats",
        "rtt_us",
        u64::try_from(stats.path.rtt.as_micros()).unwrap_or(u64::MAX),
    );
}

/// One MASQUE client endpoint on a fresh socket. A Chrome QUIC hello, signed
/// or not, gets its profile's endpoint recipe, validated before the socket is
/// bound; an explicit rustls session keeps Quinn's default endpoint
/// configuration. Both hold segmentation back for the handshake (F20 stage 4).
pub(super) fn masque_client_endpoint(
    server_addr: SocketAddr,
    settings: &RelaySettings,
) -> anyhow::Result<quinn::Endpoint> {
    let mut config = masque_endpoint_config_for_settings(settings)?.unwrap_or_default();
    config.supported_versions(vec![1]);
    aegis_client::vm_runtime::connectivity::prepare(server_addr)?;
    let runtime =
        quinn::default_runtime().ok_or_else(|| std::io::Error::other("no async runtime found"))?;
    let socket = quinn::Runtime::wrap_udp_socket(
        &*runtime,
        super::quic_socket::bind_quic_client_socket(quic_client_bind_addr(server_addr))?,
    )?;
    Ok(masque_client_endpoint_over(config, socket, runtime)?)
}

fn masque_client_endpoint_over(
    config: quinn::EndpointConfig,
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    runtime: Arc<dyn quinn::Runtime>,
) -> std::io::Result<quinn::Endpoint> {
    // Each MASQUE session binds a fresh socket: its handshake flights leave
    // unsegmented (F20 stage 4; see aegis_core::quic_segment_gate).
    quinn::Endpoint::new_with_abstract_socket(
        config,
        None,
        aegis_core::quic_segment_gate::HandshakeSegmentGate::wrap_session(socket),
        runtime,
    )
}

pub async fn run_masque_tunnel(
    local: &mut TcpStream,
    settings: &RelaySettings,
    profile: &super::policy::RelaySessionProfile,
    target_host: String,
    target_port: u16,
    initial_payload: Option<&[u8]>,
    counters: &super::RelaySessionCounters,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(settings.connect_timeout_ms);
    #[cfg(unix)]
    let local_fd = local.as_raw_fd();
    let opened = tokio::time::timeout_at(deadline, async {
        let authority = masque_transport_authority(settings)?;
        let mut client_config =
            super::masque_crypto::masque_quic_client_config(settings, &authority)?;
        // Per-session soft-wire plan (when configured): provides per-session
        // keep-alive override and UDP IP_TTL value applied after socket bind.
        let soft_wire_plan = super::policy::relay_soft_wire_plan(
            settings,
            Some((target_host.as_str(), target_port)),
            aegis_core::current_unix_secs(),
        );
        client_config.transport_config(masque_transport_config(
            settings,
            soft_wire_plan.and_then(|p| p.masque_keep_alive_ms),
        )?);

        let server_addr = settings
            .masque_server
            .as_deref()
            .unwrap_or(&settings.server)
            .parse()
            .with_context(|| "parse masque/quic server addr")?;
        super::check_browser_profile_attempt(
            settings,
            aegis_core::TunnelTransportFamily::MasqueDerived,
        )?;
        let mut endpoint = masque_client_endpoint(server_addr, settings)?;
        let endpoint_guard = CloseEndpointOnDrop(endpoint.clone());
        endpoint.set_default_client_config(client_config);
        // Soft-wire UDP TTL: applied after the endpoint binds the UDP
        // socket so the QUIC initial datagram carries the chosen TTL. Emit
        // the per-session resolved plan as a relay_soft_wire_applied event
        // so wire diversity is observable in evidence captures alongside
        // the TCP transports.
        super::apply_soft_wire_plan_to_masque_endpoint(
            &endpoint,
            settings,
            Some((target_host.as_str(), target_port)),
            soft_wire_plan,
        );

        // Bound the QUIC dial by relay.connect_timeout_ms, like every other
        // transport. Without it an unreachable endpoint stalls here until the
        // advertised QUIC idle timeout (the Chrome profile, never above
        // relay.masque_max_idle_timeout_ms), which blocks the endpoint loop in
        // relay.rs from reaching the next relay. When this timeout was the
        // operator default of 120s, a blackholed primary stalled 115s and the
        // second endpoint was never tried. The TCP transports short-circuit
        // in ~5s, so MASQUE alone defeated pool failover.
        crate::flow_timing::mark("relay_quic_connect_started", "", 0);
        let conn = aegis_client::vm_runtime::connectivity::handshake(
            server_addr,
            deadline,
            endpoint.connect(server_addr, &authority.authority_host)?,
        )
        .await
        .context("quic connect")?;
        mark_quic_handshake_stats(&conn);
        let sampler = aegis_client::connection::sample_quic(&conn);
        let quic = h3_quinn::Connection::new(conn);
        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true).enable_datagram(true);
        let (_h3_conn, mut send_request) = builder.build::<_, _, Bytes>(quic).await?;

        if local_session_pre_open_aborted(local, initial_payload) {
            return Ok(None);
        }

        let req = TunnelRequest {
            host: target_host,
            port: target_port,
        };
        let target_authority = format_target_authority(&req.host, req.port);
        let mut request = http::Request::builder()
            // Standard CONNECT semantics for TCP path; AEGIS auth/ack stays in encrypted body frame.
            .method("CONNECT")
            .uri(format!("https://{target_authority}"))
            .body(())?;
        super::apply_masque_request_shape_headers(request.headers_mut(), profile)?;
        let mut req_stream = match send_request
            .send_request(request)
            .await
            .context("send h3 CONNECT request")
        {
            Ok(req_stream) => req_stream,
            Err(err) => {
                if local_session_pre_open_aborted(local, initial_payload) {
                    return Ok(None);
                }
                return Err(err);
            }
        };
        if let Err(err) = req_stream
            .send_data(Bytes::from(seal_tunnel_request(
                &req,
                settings.auth_token.as_bytes(),
            )?))
            .await
            .context("send h3 CONNECT tunnel request")
        {
            if local_session_pre_open_aborted(local, initial_payload) {
                return Ok(None);
            }
            return Err(err);
        }

        if local_session_pre_open_aborted(local, initial_payload) {
            return Ok(None);
        }

        let response = match req_stream
            .recv_response()
            .await
            .context("receive h3 CONNECT response")
        {
            Ok(response) => response,
            Err(err) => {
                if local_session_pre_open_aborted(local, initial_payload) {
                    return Ok(None);
                }
                return Err(err);
            }
        };
        if !response.status().is_success() {
            anyhow::bail!("h3 CONNECT status {}", response.status());
        }
        let resp_frame = req_stream
            .recv_data()
            .await
            .context("read h3 CONNECT tunnel response")?
            .ok_or_else(|| anyhow::anyhow!("h3 CONNECT closed before tunnel response"));
        let mut resp_frame = match resp_frame {
            Ok(resp_frame) => resp_frame,
            Err(err) => {
                if local_session_pre_open_aborted(local, initial_payload) {
                    return Ok(None);
                }
                return Err(err);
            }
        };
        let resp_frame = resp_frame.copy_to_bytes(resp_frame.remaining());
        let resp = open_tunnel_response(resp_frame.as_ref(), settings.auth_token.as_bytes())?;
        if resp.status != TunnelStatus::Ok {
            return Err(super::tunnel_response_error(
                "h3 CONNECT tunnel error",
                resp.status,
                resp.message,
            ));
        }
        anyhow::Ok(Some((
            req_stream,
            send_request,
            _h3_conn,
            endpoint,
            endpoint_guard,
            sampler,
        )))
    })
    .await
    .with_context(|| {
        format!(
            "masque tunnel establishment timed out after {}ms",
            settings.connect_timeout_ms
        )
    })??;
    let Some((req_stream, _send_request, _h3_conn, endpoint, _endpoint_guard, _sampler)) = opened
    else {
        return Ok(());
    };
    counters.mark_opened();
    crate::ingress::broker::admit_held_socks_connect(local).await?;
    let (mut send_stream, mut recv_stream) = req_stream.split();
    if let Some(payload) = initial_payload.filter(|payload| !payload.is_empty()) {
        if let Err(err) = send_stream
            .send_data(Bytes::copy_from_slice(payload))
            .await
            .context("send prefetched h3 CONNECT data")
        {
            if benign_h3_stream_close(&err) {
                return Ok(());
            }
            return Err(err);
        }
        policy::maybe_delay(profile).await;
    }

    let (mut local_read, mut local_write) = tokio::io::split(local);
    let uplink = async {
        let mut buf = vec![0u8; policy::write_chunk_size(profile)];
        // A bulk upload is not paused between writes (super::uplink_pace).
        let mut uplink = super::uplink_pace::UplinkPace::new();
        let mut queued = None;
        loop {
            let n = match queued.take() {
                Some(n) => n,
                None => local_read.read(&mut buf).await?,
            };
            if n == 0 {
                break;
            }
            counters.add_sent(n);
            if let Err(err) = send_stream
                .send_data(Bytes::copy_from_slice(&buf[..n]))
                .await
                .context("send h3 CONNECT data")
            {
                if benign_h3_stream_close(&err) {
                    break;
                }
                return Err(err);
            }
            queued = uplink
                .after_write(profile, &mut local_read, &mut buf)
                .await?;
        }
        if let Err(err) = send_stream
            .finish()
            .await
            .context("finish h3 CONNECT request stream")
        {
            if !benign_h3_stream_close(&err) {
                return Err(err);
            }
        }
        anyhow::Ok(())
    };
    let downlink = async {
        loop {
            let next = match recv_stream
                .recv_data()
                .await
                .context("read h3 CONNECT data")
            {
                Ok(next) => next,
                Err(err) => {
                    if benign_h3_stream_close(&err) {
                        break;
                    }
                    return Err(err);
                }
            };
            let Some(mut chunk) = next else {
                break;
            };
            let chunk = chunk.copy_to_bytes(chunk.remaining());
            counters.add_received(chunk.len());
            if let Err(err) = local_write.write_all(chunk.as_ref()).await {
                #[cfg(unix)]
                if super::local_session_aborted_fd(local_fd) {
                    return Ok(());
                }
                return Err(err.into());
            }
        }
        // As over gRPC: without this the program never sees the target close.
        local_write.shutdown().await?;
        anyhow::Ok(())
    };
    tokio::try_join!(uplink, downlink)?;
    close_masque_endpoint(&endpoint).await;
    Ok(())
}

pub async fn run_udp_association(
    control: UdpSessionControl,
    udp_socket: UdpSocket,
    settings: &RelaySettings,
    profile: &super::policy::RelaySessionProfile,
    family: super::TunnelTransportFamily,
    source_policy: UdpAssociateSourcePolicy,
) -> anyhow::Result<()> {
    run_udp_association_observed(
        control,
        udp_socket,
        settings,
        profile,
        family,
        source_policy,
        #[cfg(test)]
        None,
    )
    .await
}

async fn run_udp_association_observed(
    control: UdpSessionControl,
    udp_socket: UdpSocket,
    settings: &RelaySettings,
    profile: &super::policy::RelaySessionProfile,
    family: super::TunnelTransportFamily,
    source_policy: UdpAssociateSourcePolicy,
    #[cfg(test)] observation: Option<std::sync::Arc<association_tests::AssociationProbe>>,
) -> anyhow::Result<()> {
    let settings = settings.clone();
    let mut control_closed = std::pin::pin!(wait_for_udp_session_close(control));

    let (incoming_tx, mut incoming_rx) =
        mpsc::channel::<TaggedAssociateDownlink>(ASSOCIATE_DOWNLINK_QUEUE);
    let mut recv_buf = vec![0u8; 65_535];
    let mut client_udp_peer: Option<SocketAddr> = None;
    let mut tunnels = HashMap::<ConnectTarget, AssociateFlowEntry>::new();
    let mut tasks = tokio::task::JoinSet::new();
    // Owner of the flows' indirect workers (connection drivers, endpoints).
    let workers = Arc::new(super::association_workers::AssociationWorkers::default());
    let mut generation = 0u64;
    let flow_idle = ASSOCIATE_FLOW_IDLE;
    #[cfg(test)]
    let flow_idle = observation
        .as_ref()
        .and_then(|probe| probe.flow_idle())
        .unwrap_or(flow_idle);
    let sweep_period = ASSOCIATE_SWEEP;
    #[cfg(test)]
    let sweep_period = observation
        .as_ref()
        .and_then(|probe| probe.sweep_period())
        .unwrap_or(sweep_period);
    let mut sweep = tokio::time::interval(sweep_period);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the interval's immediate first tick. Idle lifetime begins at the
    // accepted datagram, not at association construction.
    sweep.tick().await;

    let session = async {
        loop {
            tokio::select! {
                biased;
                completed = tasks.join_next(), if !tasks.is_empty() => {
                    match completed {
                        Some(Ok((target, child_generation, result))) => {
                            let current_generation = tunnels
                                .get(&target)
                                .is_some_and(|entry| entry.generation == child_generation);
                            if current_generation {
                                tunnels.remove(&target);
                                #[cfg(test)]
                                if let Some(probe) = &observation {
                                    probe.retired(&target, child_generation);
                                }
                            }
                            if let Err(error) = result {
                                if current_generation {
                                    super::emit_udp_associate_target_failure(
                                        &settings,
                                        profile,
                                        family,
                                        &target,
                                        &error,
                                    );
                                }
                                tracing::warn!(
                                    event_code = "udp_associate_target_flow_failed",
                                    "connect-udp target flow ended"
                                );
                            }
                        }
                        Some(Err(error)) => {
                            let task_id = error.id();
                            tunnels.retain(|_target, entry| {
                                let retain = entry.abort.id() != task_id;
                                #[cfg(test)]
                                if !retain {
                                    if let Some(probe) = &observation { probe.retired(_target, entry.generation); }
                                }
                                retain
                            });
                            tracing::warn!(
                                event_code = "udp_associate_target_task_failed",
                                "connect-udp target task ended abnormally"
                            );
                        }
                        None => {}
                    }
                }
                _ = sweep.tick() => {
                    workers.reap_finished();
                    let now = Instant::now();
                    let expired: Vec<_> = tunnels
                        .iter()
                        .filter(|(_, entry)| now.duration_since(entry.last_activity) >= flow_idle)
                        .map(|(target, entry)| (target.clone(), entry.generation))
                        .collect();
                    for (target, expired_generation) in expired {
                        if tunnels.get(&target).is_some_and(|entry| entry.generation == expired_generation) {
                            if let Some(entry) = tunnels.remove(&target) {
                                #[cfg(test)]
                                if let Some(probe) = &observation { probe.retired(&target, entry.generation); }
                                entry.abort.abort();
                            }
                        }
                    }
                }
                incoming = incoming_rx.recv() => {
                    let Some(downlink) = incoming else {
                        break;
                    };
                    #[cfg(test)]
                    let tagged = (downlink.packet.target.clone(), downlink.generation);
                    #[cfg(test)]
                    let activity_before = tunnels.get(&tagged.0).map(|entry| entry.last_activity);
                    let Some(packet) = accept_associate_downlink(&mut tunnels, downlink) else {
                        #[cfg(test)]
                        if let Some(probe) = &observation {
                            let activity_after = tunnels.get(&tagged.0).map(|entry| entry.last_activity);
                            probe.stale_downlink_dropped(
                                &tagged.0,
                                tagged.1,
                                tunnels.get(&tagged.0).map(|entry| entry.generation),
                                activity_before == activity_after,
                            );
                        }
                        continue;
                    };
                    if let Some(peer) = client_udp_peer {
                        let out = socks5::encode_udp_packet(&packet.target, &packet.payload)?;
                        udp_socket.send_to(&out, peer).await?;
                    }
                }
                received = udp_socket.recv_from(&mut recv_buf) => {
                    let Some((n, peer)) = super::associate_receive::datagram(received)? else { continue };
                    // Source policy runs before parsing and before the first
                    // latch; a latched peer is never replaced by another port.
                    if !source_policy.admits_datagram(client_udp_peer, peer) {
                        #[cfg(test)]
                        if let Some(probe) = &observation { probe.source_rejected(client_udp_peer); }
                        continue;
                    }
                    let Ok(packet) = socks5::parse_udp_packet(&recv_buf[..n]) else {
                        #[cfg(test)]
                        if let Some(probe) = &observation { probe.malformed(); }
                        continue;
                    };
                    if client_udp_peer.is_none() {
                        client_udp_peer = Some(peer);
                        if !source_policy.declared_port_known() {
                            // RFC 1928 zeros: the first datagram from the
                            // control IP chose this port. Count and log it;
                            // `socks.udp_require_declared_port` refuses these.
                            let total = ZERO_DECLARATION_LATCHES
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                .saturating_add(1);
                            tracing::info!(
                                event_code = "udp_associate_zero_declaration_latch",
                                total,
                                "UDP ASSOCIATE latched an undeclared source port"
                            );
                            #[cfg(test)]
                            if let Some(probe) = &observation { probe.zero_declaration_latched(); }
                        }
                    }
                    let target = packet.target.clone();
                    #[cfg(test)]
                    let was_existing = tunnels.contains_key(&target);
                    let flow_generation = match tunnels.get_mut(&target) {
                        Some(entry) => entry.generation,
                        None => {
                            if tunnels.len() >= MAX_ASSOCIATE_TARGETS {
                                #[cfg(test)]
                                if let Some(probe) = &observation {
                                    probe.refused_at_cap(&target, tunnels.len());
                                }
                                continue;
                            }
                            let (tx, rx) = mpsc::channel(ASSOCIATE_TARGET_QUEUE);
                            let queued_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                            let task_target = packet.target.clone();
                            generation = generation.wrapping_add(1);
                            let task_generation = generation;
                            let task_incoming = incoming_tx.clone();
                            let flow = relay_associate_flow(settings.clone(), task_target.clone());
                            #[cfg(test)]
                            let flow = observation
                                .as_ref()
                                .and_then(|probe| probe.flow_override(&task_target, task_generation))
                                .unwrap_or(flow);
                            // Inside this scope the flow's connection drivers and
                            // QUIC endpoints are adopted, even when it is aborted.
                            let abort = tasks.spawn(workers.scope(run_associate_target(
                                task_target,
                                task_generation,
                                rx,
                                task_incoming,
                                flow,
                            )));
                            tunnels.insert(target.clone(), AssociateFlowEntry {
                                generation: task_generation,
                                sender: tx,
                                queued_bytes,
                                last_activity: Instant::now(),
                                abort,
                            });
                            #[cfg(test)]
                            if let Some(probe) = &observation {
                                probe.admitted(&target, task_generation, tunnels.len());
                            }
                            task_generation
                        }
                    };
                    let queue_result = tunnels
                        .get_mut(&target)
                        .filter(|entry| entry.generation == flow_generation)
                        .map(|entry| queue_associate_payload(entry, packet.payload));
                    #[cfg(test)]
                    if was_existing && matches!(queue_result, Some(AssociateQueueResult::Queued)) {
                        if let Some(probe) = &observation {
                            probe.existing_queued(&target, flow_generation);
                        }
                    }
                    #[cfg(test)]
                    if matches!(queue_result, Some(AssociateQueueResult::Full)) {
                        if let Some(probe) = &observation {
                            let queued = tunnels.get(&target).map_or(0, |entry| {
                                entry.queued_bytes.load(std::sync::atomic::Ordering::Acquire)
                            });
                            probe.queue_full(&target, flow_generation, queued);
                        }
                    }
                    if matches!(queue_result, Some(AssociateQueueResult::Closed)) {
                        if let Some(entry) = tunnels.remove(&target) {
                            #[cfg(test)]
                            if let Some(probe) = &observation { probe.retired(&target, entry.generation); }
                            entry.abort.abort();
                        }
                    }
                }
            }
        }
        anyhow::Ok(())
    };
    // Cancellation must interrupt every stage, including opening a pool entry
    // or awaiting queue/socket capacity inside the session loop.
    let result = tokio::select! {
        biased;
        _ = &mut control_closed => {
            #[cfg(test)]
            if let Some(probe) = &observation { probe.control_closed(); }
            Ok(())
        },
        result = session => result,
    };
    drop(tunnels);
    tasks.shutdown().await;
    // Every target future is dropped now, so each aborted connection task and
    // closed endpoint of every generation has been adopted. Join them.
    let joined = workers
        .join(ASSOCIATE_WORKER_JOIN, ASSOCIATE_ENDPOINT_DRAIN)
        .await;
    if joined.unfinished != 0 || joined.detached != 0 {
        tracing::warn!(
            event_code = "udp_associate_indirect_workers_unfinished",
            adopted = joined.adopted_total,
            joined = joined.joined,
            unfinished = joined.unfinished,
            draining = joined.draining,
            detached = joined.detached,
            "connect-udp association left aborted indirect workers unjoined"
        );
    }
    #[cfg(test)]
    if let Some(probe) = &observation {
        probe.indirect_workers_joined(joined);
        probe.shutdown_joined();
    }
    result
}

/// Outcome of a MASQUE direct UDP health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueUdpHealth {
    pub ok: bool,
    pub target: String,
    pub detail: String,
}

/// Health-check the MASQUE direct CONNECT-UDP path for the `wide-udp-direct`
/// product mode: connect to the MASQUE endpoint, open CONNECT-UDP to a
/// controlled echo `target`, send a nonce datagram, and verify the echo.
///
/// On success emits `masque_udp_health_succeeded`; on any failure emits
/// `masque_udp_health_failed`. The caller MUST NOT fall back to native UDP on
/// failure — generic UDP stays blocked/fail-closed (the firewall already blocks
/// it; this check only decides whether MASQUE direct may additionally carry it).
pub async fn masque_udp_health_check(
    settings: &RelaySettings,
    target_host: &str,
    target_port: u16,
    nonce: &[u8],
) -> MasqueUdpHealth {
    let target = ConnectTarget {
        host: target_host.to_string(),
        port: target_port,
    };
    let target_label = format!("{target_host}:{target_port}");
    let result = match policy::build_session_profile_with_brain_bias(
        settings,
        Some((target_host, target_port)),
        Default::default(),
    ) {
        Ok(profile) => run_masque_udp_datagram_once(settings, &profile, target, nonce).await,
        Err(error) => Err(error),
    };
    let health = match result {
        Ok(echo) if echo == nonce => MasqueUdpHealth {
            ok: true,
            target: target_label.clone(),
            detail: "connect-udp echo matched nonce".to_string(),
        },
        Ok(echo) => MasqueUdpHealth {
            ok: false,
            target: target_label.clone(),
            detail: format!(
                "connect-udp echo mismatch ({} bytes back, expected {})",
                echo.len(),
                nonce.len()
            ),
        },
        Err(e) => MasqueUdpHealth {
            ok: false,
            target: target_label.clone(),
            detail: format!("connect-udp failed: {e}"),
        },
    };
    let (level, code) = if health.ok {
        ("info", RuntimeEventCode::MasqueUdpHealthSucceeded)
    } else {
        ("warn", RuntimeEventCode::MasqueUdpHealthFailed)
    };
    runtime_jsonl::emit(
        level,
        code,
        "masque direct udp health check",
        json!({
            "target": health.target,
            "ok": health.ok,
            "detail": health.detail,
            "no_native_fallback": true,
        }),
    );
    health
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn run_masque_udp_datagram_once(
    settings: &RelaySettings,
    profile: &super::policy::RelaySessionProfile,
    target: ConnectTarget,
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(settings.connect_timeout_ms);
    let settings = settings.clone();
    emit_udp_datagram_stage("connect_start", &settings, &target, payload.len());
    let (endpoint, _endpoint_guard, req_stream, send_request, h3_conn, _sampler) =
        tokio::time::timeout_at(deadline, async {
            // Same crypto seam as the CONNECT-TCP path: these two UDP paths used to
            // build their own rustls config and so kept a rustls ClientHello even when
            // the Chrome-like backend was selected.
            let authority = masque_transport_authority(&settings)?;
            let mut client_config =
                super::masque_crypto::masque_quic_client_config(&settings, &authority)?;
            client_config.transport_config(masque_transport_config(&settings, None)?);

            let server_addr = settings
                .masque_server
                .as_deref()
                .unwrap_or(&settings.server)
                .parse()
                .with_context(|| "parse connect-udp server addr")?;
            super::check_browser_profile_attempt(
                &settings,
                aegis_core::TunnelTransportFamily::MasqueDerived,
            )?;
            let mut endpoint = masque_client_endpoint(server_addr, &settings)?;
            let endpoint_guard = CloseEndpointOnDrop(endpoint.clone());
            endpoint.set_default_client_config(client_config);

            let connecting = endpoint
                .connect(server_addr, &authority.authority_host)
                .context("start h3/masque connect")?;
            let conn = aegis_client::vm_runtime::connectivity::handshake(
                server_addr,
                deadline,
                connecting,
            )
            .await
            .context("connect h3/masque server")?;
            emit_udp_datagram_stage("connect_ready", &settings, &target, payload.len());
            let sampler = aegis_client::connection::sample_quic(&conn);
            let quic = h3_quinn::Connection::new(conn);
            let mut builder = h3::client::builder();
            builder.enable_extended_connect(true).enable_datagram(true);
            let (h3_conn, mut send_request) = builder.build::<_, _, Bytes>(quic).await?;

            let authority = masque_authority(&settings)?;
            let path = build_connect_udp_path(&profile.masque_path, &target.host, target.port)?;
            let uri = format!("https://{}{}", authority, path);
            let mut request = http::Request::builder()
                .method("CONNECT")
                .uri(uri)
                .header("capsule-protocol", "?1")
                .header(
                    http::header::AUTHORIZATION,
                    connect_udp_credential(&settings, &target.host, target.port)?,
                )
                .body(())?;
            super::apply_masque_request_shape_headers(request.headers_mut(), profile)?;
            request.extensions_mut().insert(Protocol::CONNECT_UDP);

            let mut req_stream = send_request
                .send_request(request)
                .await
                .context("send connect-udp request")?;
            emit_udp_datagram_stage(
                "connect_udp_request_sent",
                &settings,
                &target,
                payload.len(),
            );
            let response = req_stream
                .recv_response()
                .await
                .context("receive connect-udp response")?;
            if !response.status().is_success() {
                anyhow::bail!("connect-udp status {}", response.status());
            }
            emit_udp_datagram_stage(
                "connect_udp_response_ready",
                &settings,
                &target,
                payload.len(),
            );
            anyhow::Ok((
                endpoint,
                endpoint_guard,
                req_stream,
                send_request,
                h3_conn,
                sampler,
            ))
        })
        .await
        .with_context(|| {
            format!(
                "masque datagram establishment timed out after {}ms",
                settings.connect_timeout_ms
            )
        })??;

    let stream_id = req_stream.id();
    let mut datagram_sender = h3_conn.get_datagram_sender(stream_id);
    let mut datagram_reader = h3_conn.get_datagram_reader();
    let response = async {
        datagram_sender
            .send_datagram(Bytes::from(encode_connect_udp_payload(payload)))
            .map_err(|e| anyhow::anyhow!("send connect-udp datagram: {e}"))?;
        emit_udp_datagram_stage(
            "connect_udp_datagram_sent",
            &settings,
            &target,
            payload.len(),
        );

        let response = tokio::time::timeout(
            std::time::Duration::from_millis(settings.connect_timeout_ms),
            async move {
                loop {
                    let datagram = datagram_reader
                        .read_datagram()
                        .await
                        .map_err(|e| anyhow::anyhow!("read connect-udp datagram: {e}"))?;
                    if datagram.stream_id() != stream_id {
                        continue;
                    }
                    return decode_connect_udp_payload(datagram.into_payload());
                }
            },
        )
        .await
        .context("receive connect-udp datagram timeout")??;
        emit_udp_datagram_stage(
            "connect_udp_response_received",
            &settings,
            &target,
            response.len(),
        );
        anyhow::Ok(response)
    }
    .await
    .map_err(super::udp_payload_committed)?;

    drop(req_stream);
    drop(datagram_sender);
    drop(send_request);
    drop(h3_conn);
    // A one-shot CONNECT-UDP owns its endpoint. Close it explicitly so the
    // relay releases the shared connection permit immediately instead of
    // relying on transport-idle semantics defeated by keepalives.
    close_masque_endpoint(&endpoint).await;
    Ok(response)
}

/// Forward a single datagram over MASQUE **direct** CONNECT-UDP for the wide
/// `udp_policy = masque_direct` send bridge, building the session profile
/// internally (the wide module cannot reach `relay::policy`). Returns the
/// relay-side response datagram on success.
///
/// This is the *send leg* of the wide UDP bridge: the NFQUEUE verdict layer
/// observes a generic UDP flow, DROPs the original packet (never a native
/// fallback), and hands the payload here. The response is proven at the relay
/// but is NOT injected back to the local app — NFQUEUE is verdict-only, so the
/// bridge is honestly send-only. The caller keeps the packet DROPped on every
/// outcome, success or failure.
#[allow(dead_code)]
pub async fn run_masque_udp_send(
    settings: &RelaySettings,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let target = ConnectTarget {
        host: target_host.to_string(),
        port: target_port,
    };
    let profile = policy::build_session_profile_with_brain_bias(
        settings,
        Some((target_host, target_port)),
        Default::default(),
    )?;
    run_masque_udp_datagram_once(settings, &profile, target, payload).await
}

async fn wait_for_udp_session_close(control: UdpSessionControl) {
    match control {
        UdpSessionControl::SocksControl(mut control) => {
            let mut buf = [0u8; 256];
            loop {
                match control.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        UdpSessionControl::Detached => std::future::pending::<()>().await,
    }
}

/// Persistent per-flow MASQUE CONNECT-UDP tunnel for the wide IPv6 TUN UDP leg.
/// ONE QUIC/CONNECT-UDP session per target flow, reused for EVERY datagram of the
/// flow (unlike the one-shot [`run_masque_udp_send`]) — required for multi-datagram
/// UDP (QUIC/HTTP3, real-time, VPN-in-UDP). Datagrams to send arrive on
/// `outbound_rx`; responses are pushed to `incoming_tx`. Returns when `outbound_rx`
/// closes (the engine drops the flow on idle) or the QUIC session ends.
// Test-only owning wrapper retained for the lifecycle regression; production
// full-wide callers use the generic policy failover entry point, which borrows
// the same receiver across MASQUE and gRPC attempts.
#[cfg(test)]
pub async fn run_masque_udp_flow(
    settings: &RelaySettings,
    target_host: &str,
    target_port: u16,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    incoming_tx: mpsc::Sender<UdpPacket>,
) -> anyhow::Result<()> {
    run_masque_udp_flow_borrowed(
        settings,
        target_host,
        target_port,
        &mut outbound_rx,
        &incoming_tx,
    )
    .await
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) async fn run_masque_udp_flow_borrowed(
    settings: &RelaySettings,
    target_host: &str,
    target_port: u16,
    outbound_rx: &mut mpsc::Receiver<Vec<u8>>,
    incoming_tx: &mpsc::Sender<UdpPacket>,
) -> anyhow::Result<()> {
    let profile = policy::build_session_profile_with_brain_bias(
        settings,
        Some((target_host, target_port)),
        Default::default(),
    )?;
    let target = ConnectTarget {
        host: target_host.to_string(),
        port: target_port,
    };
    run_single_connect_udp_tunnel(settings.clone(), profile, target, outbound_rx, incoming_tx).await
}

pub(super) async fn run_single_connect_udp_tunnel(
    settings: RelaySettings,
    profile: super::policy::RelaySessionProfile,
    target: ConnectTarget,
    outbound_rx: &mut mpsc::Receiver<Vec<u8>>,
    incoming_tx: &mpsc::Sender<UdpPacket>,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(settings.connect_timeout_ms);
    let (endpoint, _endpoint_guard, req_stream, send_request, h3_conn, _sampler) =
        tokio::time::timeout_at(deadline, async {
            // Same crypto seam as the CONNECT-TCP path: these two UDP paths used to
            // build their own rustls config and so kept a rustls ClientHello even when
            // the Chrome-like backend was selected.
            let authority = masque_transport_authority(&settings)?;
            let mut client_config =
                super::masque_crypto::masque_quic_client_config(&settings, &authority)?;
            client_config.transport_config(masque_transport_config(&settings, None)?);

            let server_addr = settings
                .masque_server
                .as_deref()
                .unwrap_or(&settings.server)
                .parse()
                .with_context(|| "parse connect-udp server addr")?;
            super::check_browser_profile_attempt(
                &settings,
                aegis_core::TunnelTransportFamily::MasqueDerived,
            )?;
            let mut endpoint = masque_client_endpoint(server_addr, &settings)?;
            let endpoint_guard = CloseEndpointOnDrop(endpoint.clone());
            endpoint.set_default_client_config(client_config);

            // Same bound as the other dials: an unreachable origin must fail fast so the
            // caller can move on, not hang until quinn's idle timeout.
            let conn = aegis_client::vm_runtime::connectivity::handshake(
                server_addr,
                deadline,
                endpoint.connect(server_addr, &authority.authority_host)?,
            )
            .await
            .context("connect h3/masque server")?;
            let sampler = aegis_client::connection::sample_quic(&conn);
            let quic = h3_quinn::Connection::new(conn);
            let mut builder = h3::client::builder();
            builder.enable_extended_connect(true).enable_datagram(true);
            let (h3_conn, mut send_request) = builder.build::<_, _, Bytes>(quic).await?;

            let authority = masque_authority(&settings)?;
            let path = build_connect_udp_path(&profile.masque_path, &target.host, target.port)?;
            let uri = format!("https://{}{}", authority, path);
            let mut request = http::Request::builder()
                .method("CONNECT")
                .uri(uri)
                .header("capsule-protocol", "?1")
                .header(
                    http::header::AUTHORIZATION,
                    connect_udp_credential(&settings, &target.host, target.port)?,
                )
                .body(())?;
            super::apply_masque_request_shape_headers(request.headers_mut(), &profile)?;
            request.extensions_mut().insert(Protocol::CONNECT_UDP);

            let mut req_stream = send_request
                .send_request(request)
                .await
                .context("send connect-udp request")?;
            let response = req_stream
                .recv_response()
                .await
                .context("receive connect-udp response")?;
            if !response.status().is_success() {
                anyhow::bail!("connect-udp status {}", response.status());
            }
            anyhow::Ok((
                endpoint,
                endpoint_guard,
                req_stream,
                send_request,
                h3_conn,
                sampler,
            ))
        })
        .await
        .with_context(|| {
            format!(
                "masque datagram establishment timed out after {}ms",
                settings.connect_timeout_ms
            )
        })??;

    let stream_id = req_stream.id();
    let mut datagram_sender = h3_conn.get_datagram_sender(stream_id);
    let mut datagram_reader = h3_conn.get_datagram_reader();

    let mut payload_committed = false;
    let result = async {
    loop {
        tokio::select! {
            outbound = outbound_rx.recv() => {
                let Some(payload) = outbound else {
                    break;
                };
                payload_committed = true;
                datagram_sender
                    .send_datagram(Bytes::from(encode_connect_udp_payload(&payload)))
                    .map_err(|e| anyhow::anyhow!("send connect-udp datagram: {e}"))?;
            }
            datagram = datagram_reader.read_datagram() => {
                let datagram = datagram.map_err(|e| anyhow::anyhow!("read connect-udp datagram: {e}"))?;
                if datagram.stream_id() != stream_id {
                    continue;
                }
                let payload = decode_connect_udp_payload(datagram.into_payload())?;
                if incoming_tx.send(UdpPacket {
                    target: target.clone(),
                    payload,
                }).await.is_err() {
                    break;
                }
            }
        }
    }
    anyhow::Ok(())
    }.await;
    if let Err(err) = result {
        return Err(if payload_committed {
            super::udp_payload_committed(err)
        } else {
            err
        });
    }

    drop(req_stream);
    drop(datagram_sender);
    drop(datagram_reader);
    drop(send_request);
    drop(h3_conn);
    // `outbound_rx` closing is the full-wide flow teardown signal. Explicitly
    // close the dedicated QUIC endpoint before waiting; otherwise keepalive
    // traffic prevents `wait_idle()` from ever completing and leaks a relay
    // permit for every expired UDP flow.
    close_masque_endpoint(&endpoint).await;
    Ok(())
}

/// Seal a `TunnelRequest` for this CONNECT-UDP target and format it as an
/// `Authorization: Bearer` value.
///
/// The relay refuses CONNECT-UDP without a valid credential; without this the MASQUE
/// path would accept datagrams from any peer that knows the (compiled-in, public)
/// path, turning the relay into an open UDP proxy and a one-packet AEGIS oracle.
/// The host/port are bound into the sealed frame so a credential minted for one
/// target cannot be replayed onto another.
fn connect_udp_credential(
    settings: &RelaySettings,
    host: &str,
    port: u16,
) -> anyhow::Result<String> {
    let sealed = seal_tunnel_request(
        &TunnelRequest {
            host: host.to_string(),
            port,
        },
        settings.auth_token.as_bytes(),
    )?;
    Ok(format!("Bearer {}", hex::encode(sealed)))
}

fn encode_connect_udp_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    // Context ID 0 = raw UDP payloads.
    out.push(0);
    out.extend_from_slice(payload);
    out
}

fn decode_connect_udp_payload(payload: Bytes) -> anyhow::Result<Vec<u8>> {
    let bytes = payload.as_ref();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes[0] != 0 {
        anyhow::bail!("unsupported CONNECT-UDP context id");
    }
    Ok(bytes[1..].to_vec())
}

fn masque_authority(settings: &RelaySettings) -> anyhow::Result<String> {
    let port = masque_server_port(settings)?;
    let authority = masque_transport_authority(settings)?;
    let host = format_authority_host(&authority.authority_host);
    if port == 443 {
        Ok(host)
    } else {
        Ok(format!("{host}:{port}"))
    }
}

fn masque_server_port(settings: &RelaySettings) -> anyhow::Result<u16> {
    let raw = settings
        .masque_server
        .as_deref()
        .unwrap_or(&settings.server);
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr.port());
    }
    raw.rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("cannot determine MASQUE server port from {raw}"))
}

fn format_target_authority(host: &str, port: u16) -> String {
    format!("{}:{port}", format_authority_host(host))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::time::{timeout, Duration};

    const OPEN_FIXTURE_MS: u64 = 3_000;

    #[test]
    fn signed_masque_endpoint_selects_complete_measured_recipe_before_socket() {
        let mut settings = RelaySettings::default();
        // The default backend is the Chrome hello: with chrome-like-quic its
        // unsigned endpoint carries the stable recipe; without it, rustls.
        #[cfg(feature = "chrome-like-quic")]
        {
            let unsigned = masque_endpoint_config_for_settings(&settings)
                .unwrap()
                .expect("unsigned Chrome QUIC endpoint recipe");
            assert!(format!("{unsigned:?}").contains("grease_quic_bit: false"));
        }
        #[cfg(not(feature = "chrome-like-quic"))]
        assert!(masque_endpoint_config_for_settings(&settings)
            .unwrap()
            .is_none());
        settings.tls_backend = aegis_core::RelayTlsBackend::Rustls;
        assert!(masque_endpoint_config_for_settings(&settings)
            .unwrap()
            .is_none());

        settings.browser_profile_id =
            Some(aegis_chrome_profile::active_browser_profile_id().to_owned());
        settings.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
        #[cfg(feature = "chrome-like-quic")]
        {
            let selected = masque_endpoint_config_for_settings(&settings)
                .unwrap()
                .expect("signed Chrome endpoint recipe");
            assert!(format!("{selected:?}").contains("grease_quic_bit: false"));
        }
        #[cfg(not(feature = "chrome-like-quic"))]
        assert!(masque_endpoint_config_for_settings(&settings).is_err());

        settings.browser_profile_id = Some("chrome-158.0.8127.18-unqualified".into());
        assert!(masque_endpoint_config_for_settings(&settings).is_err());
        settings.browser_profile_id =
            Some(aegis_chrome_profile::active_browser_profile_id().to_owned());
        settings.tls_backend = aegis_core::RelayTlsBackend::Rustls;
        assert!(masque_endpoint_config_for_settings(&settings).is_err());
    }

    #[tokio::test]
    async fn masque_client_socket_matches_the_server_address_family() {
        for peer in ["127.0.0.1:443", "[::1]:443"] {
            let peer: SocketAddr = peer.parse().unwrap();
            let endpoint = masque_client_endpoint(peer, &RelaySettings::default()).unwrap();
            let local = endpoint.local_addr().unwrap();
            assert_eq!(local.is_ipv4(), peer.is_ipv4());
            assert!(local.ip().is_unspecified());
            assert_ne!(local.port(), 0);
        }
    }

    #[tokio::test]
    async fn ipv4_client_port_is_exclusive_against_ipv4_relay_egress() {
        let peer: SocketAddr = "127.0.0.1:443".parse().unwrap();
        for _ in 0..8 {
            let mut egress = Vec::new();
            for _ in 0..128 {
                let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
                socket.connect(peer).unwrap();
                egress.push(socket);
            }
            let clients: Vec<_> = (0..128)
                .map(|_| masque_client_endpoint(peer, &RelaySettings::default()).unwrap())
                .collect();
            // Exercise both allocation orders: relay egress opens after QUIC
            // authentication, so a collision can break an already live client.
            for _ in 0..128 {
                let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
                socket.connect(peer).unwrap();
                egress.push(socket);
            }
            for client in &clients {
                let port = client.local_addr().unwrap().port();
                assert!(
                    egress
                        .iter()
                        .all(|socket| socket.local_addr().unwrap().port() != port),
                    "IPv4 relay egress must not reuse a live MASQUE client port"
                );
            }
            drop(clients);
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn handshake_flight_survives_an_egress_without_udp_segmentation_offload() {
        // F20 stage 4: new MASQUE flows waited ~1 s (one initial PTO) because
        // a handshake flight went out as one segmented send that the egress
        // refused; each session binds a fresh socket, so each paid it again.
        // aegis-server answers every unvalidated client with a stateless
        // Retry first (pass 2 guest: Retry at +0.5 ms, then the re-sent
        // Initial flight was segmented and lost): cover both handshakes.
        for retry in [false, true] {
            let lost = segmented_handshake_losses(retry, |socket, runtime| {
                masque_client_endpoint_over(quinn::EndpointConfig::default(), socket, runtime)
            })
            .await;
            assert_eq!(
                lost.0, 0,
                "retry={retry}: a segmented handshake flight was lost"
            );
            assert!(
                lost.1 < Duration::from_millis(500),
                "retry={retry}: handshake waited {:?}",
                lost.1
            );
        }
    }

    /// One loopback quinn handshake from a client endpoint built by
    /// `endpoint_over` on a socket that, like quinn-udp on an egress without
    /// UDP checksum offload, loses a segmented send and stops segmenting
    /// (`aegis_core::quic_segment_gate::testing`). The ClientHello is longer
    /// than one datagram, like the Chrome-class one with its post-quantum key
    /// share, so each Initial flight is two datagrams. With `retry` the
    /// server first answers with a stateless Retry, as aegis-server does.
    /// Returns the lost segmented batches and the handshake time.
    pub(in crate::relay) async fn segmented_handshake_losses(
        retry: bool,
        endpoint_over: impl FnOnce(
            Arc<dyn quinn::AsyncUdpSocket>,
            Arc<dyn quinn::Runtime>,
        ) -> std::io::Result<quinn::Endpoint>,
    ) -> (usize, Duration) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("fixture cert");
        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
            )
            .expect("server TLS");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
                    .expect("server QUIC crypto"),
            )),
            "127.0.0.1:0".parse().unwrap(),
        )
        .expect("ephemeral QUIC bind");
        let server_addr = server.local_addr().expect("server address");
        let accepted = tokio::spawn(async move {
            loop {
                let incoming = server.accept().await.expect("QUIC incoming");
                if retry && !incoming.remote_address_validated() {
                    incoming.retry().expect("stateless retry");
                    continue;
                }
                let conn = incoming.await.expect("server handshake");
                conn.closed().await;
                break;
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).expect("fixture root");
        let mut client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = (0..48)
            .map(|index| format!("aegis-gso-fixture-{index:03}-padding").into_bytes())
            .chain([b"h3".to_vec()])
            .collect();
        let socket = aegis_core::quic_segment_gate::testing::SegmentationRefusingSocket::new(
            quinn::Runtime::wrap_udp_socket(
                &quinn::TokioRuntime,
                std::net::UdpSocket::bind("127.0.0.1:0").expect("client bind"),
            )
            .expect("client socket"),
        );
        let mut endpoint =
            endpoint_over(socket.clone(), Arc::new(quinn::TokioRuntime)).expect("client endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
                .expect("client QUIC crypto"),
        )));
        let started = std::time::Instant::now();
        let conn = timeout(
            Duration::from_secs(5),
            endpoint
                .connect(server_addr, "localhost")
                .expect("start handshake"),
        )
        .await
        .expect("bounded handshake")
        .expect("client handshake");
        let elapsed = started.elapsed();
        let lost = socket.lost_batches();
        conn.close(0u32.into(), b"done");
        accepted.abort();
        (lost, elapsed)
    }

    struct LoopbackQuic {
        endpoint: quinn::Endpoint,
        settings: RelaySettings,
        cert_path: std::path::PathBuf,
    }

    impl LoopbackQuic {
        fn new() -> Self {
            use std::io::Write as _;
            static PREPARE_ROOTS: std::sync::Once = std::sync::Once::new();
            PREPARE_ROOTS.call_once(|| {
                drop(super::super::load_roots(None).expect("prepare native roots"));
            });
            let _ = rustls::crypto::ring::default_provider().install_default();
            let rcgen::CertifiedKey { cert, key_pair } =
                rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("fixture cert");
            let cert_path = std::env::temp_dir().join(format!(
                "aegis-masque-open-{}-{:016x}.pem",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cert_path)
                .expect("create fixture CA")
                .write_all(cert.pem().as_bytes())
                .expect("write fixture CA");
            let mut crypto = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
                )
                .expect("server TLS");
            crypto.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
                .expect("server QUIC crypto");
            let endpoint = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                "127.0.0.1:0".parse().unwrap(),
            )
            .expect("ephemeral QUIC bind");
            let settings = RelaySettings {
                server: endpoint.local_addr().expect("fixture address").to_string(),
                server_name: "localhost".into(),
                ca_cert: Some(cert_path.clone()),
                auth_token: "loopback-masque-test-token".into(),
                connect_timeout_ms: OPEN_FIXTURE_MS,
                tls_backend: aegis_core::RelayTlsBackend::Rustls,
                ..Default::default()
            };
            Self {
                endpoint,
                settings,
                cert_path,
            }
        }

        async fn serve_stalled(
            &self,
            kind: OpeningKind,
            stage: QuicStage,
            ready: tokio::sync::oneshot::Sender<()>,
        ) {
            let conn = self
                .endpoint
                .accept()
                .await
                .expect("QUIC incoming")
                .await
                .expect("QUIC handshake");
            if matches!(stage, QuicStage::H3) {
                let _control = conn.accept_uni().await.expect("client H3 control stream");
                ready.send(()).expect("H3 stage counter");
                assert!(
                    matches!(
                        conn.closed().await,
                        quinn::ConnectionError::ApplicationClosed(_)
                    ),
                    "cancellation sends close on the owned endpoint"
                );
                return;
            }
            let quic = h3_quinn::Connection::new(conn.clone());
            let mut builder = h3::server::builder();
            builder.enable_extended_connect(true).enable_datagram(true);
            let mut h3 = builder.build::<_, Bytes>(quic).await.expect("server H3");
            let (request, mut stream) = h3
                .accept()
                .await
                .expect("accept H3")
                .expect("request resolver")
                .resolve_request()
                .await
                .expect("resolve request");
            assert_eq!(request.method(), http::Method::CONNECT);
            match kind {
                OpeningKind::Tcp => {
                    let mut frame = stream
                        .recv_data()
                        .await
                        .expect("open data")
                        .expect("open frame");
                    let frame = frame.copy_to_bytes(frame.remaining());
                    let open = aegis_core::tunnel::open_tunnel_request(
                        &frame,
                        self.settings.auth_token.as_bytes(),
                    )
                    .expect("authenticated TCP opening control");
                    assert_eq!(open.host, "127.0.0.1");
                }
                OpeningKind::Once | OpeningKind::Flow => {
                    assert_eq!(
                        request.extensions().get::<Protocol>(),
                        Some(&Protocol::CONNECT_UDP)
                    );
                    let credential = request.headers()[http::header::AUTHORIZATION]
                        .to_str()
                        .expect("credential header");
                    let sealed = hex::decode(
                        credential
                            .strip_prefix("Bearer ")
                            .expect("bearer credential"),
                    )
                    .expect("sealed credential");
                    let open = aegis_core::tunnel::open_tunnel_request(
                        &sealed,
                        self.settings.auth_token.as_bytes(),
                    )
                    .expect("authenticated UDP opening control");
                    assert_eq!(open.host, "127.0.0.1");
                }
            }
            if matches!(stage, QuicStage::Ack) {
                stream
                    .send_response(http::Response::new(()))
                    .await
                    .expect("send headers before stalled ack");
            }
            ready.send(()).expect("authenticated open stage counter");
            // Await peer's explicit endpoint close, not server idle expiry.
            assert!(matches!(
                conn.closed().await,
                quinn::ConnectionError::ApplicationClosed(_)
            ));
        }
    }

    impl Drop for LoopbackQuic {
        fn drop(&mut self) {
            self.endpoint
                .close(quinn::VarInt::from_u32(0), b"fixture complete");
            let _ = std::fs::remove_file(&self.cert_path);
        }
    }

    struct CancelTask(tokio::task::AbortHandle);
    impl Drop for CancelTask {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum OpeningKind {
        Tcp,
        Once,
        Flow,
    }
    #[derive(Clone, Copy, Debug)]
    enum QuicStage {
        H3,
        Headers,
        Ack,
    }

    struct PausedOpeningClock;

    impl PausedOpeningClock {
        fn new() -> Self {
            tokio::time::pause();
            Self
        }
    }

    impl Drop for PausedOpeningClock {
        fn drop(&mut self) {
            tokio::time::resume();
        }
    }

    async fn assert_masque_stalled(kind: OpeningKind, stage: QuicStage, cancel: bool) {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        // This owned blocking wait both inhibits Tokio's auto-advance while
        // real QUIC I/O is pending and retains the original native watchdog.
        let mut watchdog = tokio::task::spawn_blocking(move || {
            stopped.recv_timeout(end.saturating_duration_since(std::time::Instant::now()))
        });
        let case = timeout(Duration::from_secs(20), async {
            let relay = LoopbackQuic::new();
            let mut settings = relay.settings.clone();
            if cancel {
                settings.connect_timeout_ms = 60_000;
            }
            let _clock = (!cancel).then(PausedOpeningClock::new);
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                if matches!((kind, stage), (OpeningKind::Tcp, QuicStage::H3)) {
                    // Model a loaded host delaying the peer, outside the clock
                    // whose opening deadline this fixture is testing.
                    tokio::task::spawn_blocking(|| {
                        std::thread::sleep(Duration::from_millis(OPEN_FIXTURE_MS + 100));
                    })
                    .await
                    .unwrap();
                }
                relay.serve_stalled(kind, stage, ready_tx).await;
            });
            let _server_guard = CancelTask(server.abort_handle());
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("local app bind");
            let _peer = TcpStream::connect(listener.local_addr().expect("app address"))
                .await
                .expect("app connect");
            let (mut local, _) = listener.accept().await.expect("app accept");
            let (outbound_tx, mut outbound_rx) = mpsc::channel(1);
            outbound_tx
                .send(b"not sent before open".to_vec())
                .await
                .expect("queue payload");
            let (incoming_tx, _incoming_rx) = mpsc::channel(1);
            let counters = super::super::RelaySessionCounters::default();
            let task_counters = counters.clone();
            let client = tokio::spawn(async move {
                let profile = policy::RelaySessionProfile {
                    masque_path: "/loopback/udp".into(),
                    write_chunk_size: 4096,
                    ..Default::default()
                };
                let target = ConnectTarget {
                    host: "127.0.0.1".into(),
                    port: 43210,
                };
                let result = match kind {
                    OpeningKind::Tcp => {
                        run_masque_tunnel(
                            &mut local,
                            &settings,
                            &profile,
                            target.host,
                            target.port,
                            Some(b"not sent before open"),
                            &task_counters,
                        )
                        .await
                    }
                    OpeningKind::Once => run_masque_udp_datagram_once(
                        &settings,
                        &profile,
                        target,
                        b"not sent before open",
                    )
                    .await
                    .map(|_| ()),
                    OpeningKind::Flow => {
                        run_single_connect_udp_tunnel(
                            settings,
                            profile,
                            target,
                            &mut outbound_rx,
                            &incoming_tx,
                        )
                        .await
                    }
                };
                assert_eq!(
                    outbound_rx
                        .try_recv()
                        .expect("no payload consumed during open"),
                    b"not sent before open"
                );
                result
            });
            let _client_guard = CancelTask(client.abort_handle());
            if ready_rx.await.is_err() {
                let result = client.await;
                let peer = server.await;
                panic!("{kind:?}/{stage:?} intended QUIC/H3 stage not reached; client={result:#?}; peer={peer:#?}");
            }
            if cancel {
                client.abort();
                assert!(client.await.expect_err("cancelled client").is_cancelled());
            } else {
                // Charge exactly the unchanged opening budget only after the
                // peer has reached the intended stalled protocol stage. Host
                // scheduling and real UDP readiness must not choose the stage.
                tokio::time::advance(Duration::from_millis(OPEN_FIXTURE_MS - 1)).await;
                tokio::task::yield_now().await;
                assert!(!client.is_finished(), "opening must not time out early");
                // Tokio's timer wheel rounds a fractional deadline up to the
                // next millisecond; cross that tick without changing the budget.
                tokio::time::advance(Duration::from_millis(2)).await;
                let err = client
                    .await
                    .expect("client task")
                    .expect_err("opening timed out");
                assert!(
                    err.downcast_ref::<tokio::time::error::Elapsed>().is_some(),
                    "{kind:?}/{stage:?}: {err:#}"
                );
                assert!(
                    !super::super::udp_payload_was_committed(&err),
                    "opening control is not app payload"
                );
            }
            assert!(
                !counters.was_opened(),
                "pre-open failure does not mark TCP opened"
            );
            server.await.expect("peer observed endpoint close");
        });
        tokio::select! {
            result = case => result.expect("MASQUE staged opening watchdog"),
            result = &mut watchdog => panic!("MASQUE staged opening native watchdog: {result:?}"),
        }
        drop(stop);
        assert!(matches!(
            watchdog.await.expect("joined opening watchdog"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[tokio::test]
    async fn masque_establishment_bounds_h3_and_headers_for_tcp_once_and_flow() {
        for kind in [OpeningKind::Tcp, OpeningKind::Once, OpeningKind::Flow] {
            for stage in [QuicStage::H3, QuicStage::Headers] {
                assert_masque_stalled(kind, stage, false).await;
            }
        }
        assert_masque_stalled(OpeningKind::Tcp, QuicStage::Ack, false).await;
    }

    #[tokio::test]
    async fn masque_establishment_cancellation_closes_each_owned_endpoint() {
        for kind in [OpeningKind::Tcp, OpeningKind::Once, OpeningKind::Flow] {
            assert_masque_stalled(kind, QuicStage::Headers, true).await;
        }
    }

    #[tokio::test]
    async fn masque_associate_control_close_and_cancellation_abort_opening_children() {
        for cancel in [false, true] {
            timeout(Duration::from_secs(20), async {
                let relay = LoopbackQuic::new();
                let mut settings = relay.settings.clone();
                settings.connect_timeout_ms = 60_000;
                settings.udp_transport_priority =
                    Some(vec![aegis_core::TunnelTransportFamily::MasqueDerived]);
                let unused_endpoint = UdpSocket::bind("127.0.0.1:0")
                    .await
                    .expect("second endpoint bind");
                settings.endpoints = [
                    settings.server.clone(),
                    unused_endpoint.local_addr().unwrap().to_string(),
                ]
                .into_iter()
                .map(|server| aegis_core::RelayEndpointSettings {
                    server,
                    server_name: "localhost".into(),
                    masque_server: None,
                    masque_server_name: None,
                })
                .collect();
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    relay
                        .serve_stalled(OpeningKind::Flow, QuicStage::Headers, ready_tx)
                        .await;
                });
                let _server_guard = CancelTask(server.abort_handle());
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("control bind");
                let control_peer = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .expect("control connect");
                let (control, _) = listener.accept().await.expect("control accept");
                let udp = UdpSocket::bind("127.0.0.1:0")
                    .await
                    .expect("associate bind");
                let address = udp.local_addr().unwrap();
                let peer = UdpSocket::bind("127.0.0.1:0").await.expect("UDP app bind");
                let client = tokio::spawn(async move {
                    run_udp_association(
                        UdpSessionControl::SocksControl(control),
                        udp,
                        &settings,
                        &policy::RelaySessionProfile::default(),
                        aegis_core::TunnelTransportFamily::MasqueDerived,
                        UdpAssociateSourcePolicy::control_only("127.0.0.1".parse().unwrap()),
                    )
                    .await
                });
                let _client_guard = CancelTask(client.abort_handle());
                let packet = socks5::encode_udp_packet(
                    &ConnectTarget {
                        host: "127.0.0.1".into(),
                        port: 43210,
                    },
                    b"queued-before-open",
                )
                .unwrap();
                peer.send_to(&packet, address)
                    .await
                    .expect("first datagram");
                ready_rx
                    .await
                    .expect("child reached authenticated opening headers");
                if cancel {
                    client.abort();
                    assert!(client.await.expect_err("cancel associate").is_cancelled());
                    drop(control_peer);
                } else {
                    drop(control_peer);
                    client
                        .await
                        .expect("associate task")
                        .expect("control-close shutdown");
                }
                server
                    .await
                    .expect("child QUIC endpoint closed, not detached");
                let mut buf = [0u8; 2048];
                assert!(
                    timeout(
                        Duration::from_millis(80),
                        unused_endpoint.recv_from(&mut buf)
                    )
                    .await
                    .is_err(),
                    "closed association must not dial the next pool entry"
                );
            })
            .await
            .expect("owned ASSOCIATE children watchdog");
        }
    }

    #[tokio::test]
    async fn masque_udp_payload_error_is_not_retryable_or_flow_lifetime_limited() {
        for one_shot in [false, true] {
            timeout(Duration::from_secs(20), async {
                let relay = LoopbackQuic::new();
                let settings = relay.settings.clone();
                let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let conn = relay
                        .endpoint
                        .accept()
                        .await
                        .expect("incoming")
                        .await
                        .expect("QUIC");
                    let mut builder = h3::server::builder();
                    builder.enable_extended_connect(true).enable_datagram(true);
                    let mut h3 = builder
                        .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
                        .await
                        .expect("H3");
                    let (request, mut stream) = h3
                        .accept()
                        .await
                        .expect("accept")
                        .expect("resolver")
                        .resolve_request()
                        .await
                        .expect("request");
                    let credential = request.headers()[http::header::AUTHORIZATION]
                        .to_str()
                        .expect("credential");
                    let sealed = hex::decode(credential.strip_prefix("Bearer ").expect("bearer"))
                        .expect("sealed credential");
                    aegis_core::tunnel::open_tunnel_request(
                        &sealed,
                        relay.settings.auth_token.as_bytes(),
                    )
                    .expect("authenticated UDP request");
                    stream
                        .send_response(http::Response::new(()))
                        .await
                        .expect("accept open");
                    let mut reader = h3.get_datagram_reader();
                    let datagram = reader.read_datagram().await.expect("application datagram");
                    assert_eq!(datagram.stream_id(), stream.id());
                    assert_eq!(
                        decode_connect_udp_payload(datagram.into_payload()).expect("context zero"),
                        b"one application datagram"
                    );
                    seen_tx.send(()).expect("payload stage counter");
                    if !one_shot {
                        tokio::time::sleep(Duration::from_millis(OPEN_FIXTURE_MS + 100)).await;
                    }
                    conn.close(quinn::VarInt::from_u32(1), b"fixture post-payload failure");
                });
                let _guard = CancelTask(server.abort_handle());
                let (outbound_tx, mut outbound_rx) = mpsc::channel(1);
                outbound_tx
                    .send(b"one application datagram".to_vec())
                    .await
                    .expect("queue payload");
                let (incoming_tx, _incoming_rx) = mpsc::channel(1);
                let profile = policy::RelaySessionProfile {
                    masque_path: "/loopback/udp".into(),
                    ..Default::default()
                };
                let target = ConnectTarget {
                    host: "127.0.0.1".into(),
                    port: 43210,
                };
                let result = if one_shot {
                    run_masque_udp_datagram_once(
                        &settings,
                        &profile,
                        target,
                        b"one application datagram",
                    )
                    .await
                    .map(|_| ())
                } else {
                    run_single_connect_udp_tunnel(
                        settings,
                        profile,
                        target,
                        &mut outbound_rx,
                        &incoming_tx,
                    )
                    .await
                };
                seen_rx
                    .await
                    .expect("payload reached authenticated relay exactly once");
                let err = result.expect_err("post-payload failure");
                assert!(super::super::udp_payload_was_committed(&err), "{err:#}");
                if !one_shot {
                    assert!(
                        err.downcast_ref::<tokio::time::error::Elapsed>().is_none(),
                        "opening deadline is not flow lifetime"
                    );
                }
                server.await.expect("server completed");
            })
            .await
            .expect("post-payload failure watchdog");
        }
    }

    #[tokio::test]
    async fn masque_tcp_authenticated_stream_transfers_after_opening_deadline() {
        timeout(Duration::from_secs(20), async {
            let relay = LoopbackQuic::new();
            let settings = relay.settings.clone();
            let server = tokio::spawn(async move {
                let conn = relay
                    .endpoint
                    .accept()
                    .await
                    .expect("incoming")
                    .await
                    .expect("QUIC");
                let mut builder = h3::server::builder();
                builder.enable_extended_connect(true).enable_datagram(true);
                let mut h3 = builder
                    .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .expect("H3");
                let (_request, mut stream) = h3
                    .accept()
                    .await
                    .expect("accept")
                    .expect("resolver")
                    .resolve_request()
                    .await
                    .expect("request");
                let mut control = stream
                    .recv_data()
                    .await
                    .expect("read open")
                    .expect("open frame");
                let control = control.copy_to_bytes(control.remaining());
                aegis_core::tunnel::open_tunnel_request(
                    &control,
                    relay.settings.auth_token.as_bytes(),
                )
                .expect("authenticated open");
                stream
                    .send_response(http::Response::new(()))
                    .await
                    .expect("headers");
                let ack = aegis_core::tunnel::seal_tunnel_response(
                    &aegis_core::tunnel::TunnelResponse {
                        status: TunnelStatus::Ok,
                        message: String::new(),
                    },
                    relay.settings.auth_token.as_bytes(),
                )
                .expect("authenticated open ack");
                stream.send_data(Bytes::from(ack)).await.expect("send ack");
                for expected in [b"initial".as_slice(), b"late after deadline".as_slice()] {
                    let mut received = Vec::new();
                    while received.len() < expected.len() {
                        let mut chunk = stream
                            .recv_data()
                            .await
                            .expect("read data")
                            .expect("data present");
                        received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                    }
                    assert_eq!(received, expected, "each payload arrives once and in order");
                    stream
                        .send_data(Bytes::from(received))
                        .await
                        .expect("echo payload");
                }
                assert!(stream
                    .recv_data()
                    .await
                    .expect("local END_STREAM")
                    .is_none());
                stream.finish().await.expect("finish response");
                let _ = conn.closed().await;
            });
            let _server_guard = CancelTask(server.abort_handle());
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("app bind");
            let mut peer = TcpStream::connect(listener.local_addr().expect("app address"))
                .await
                .expect("connect app");
            let (mut local, _) = listener.accept().await.expect("accept app");
            let counters = super::super::RelaySessionCounters::default();
            let task_counters = counters.clone();
            let client = tokio::spawn(async move {
                run_masque_tunnel(
                    &mut local,
                    &settings,
                    &policy::RelaySessionProfile {
                        write_chunk_size: 4096,
                        ..Default::default()
                    },
                    "127.0.0.1".into(),
                    43210,
                    Some(b"initial"),
                    &task_counters,
                )
                .await
            });
            let _client_guard = CancelTask(client.abort_handle());
            let mut initial = [0u8; 7];
            peer.read_exact(&mut initial).await.expect("initial echo");
            assert_eq!(&initial, b"initial");
            assert!(
                counters.was_opened(),
                "authenticated open prevents TCP replay"
            );
            tokio::time::sleep(Duration::from_millis(OPEN_FIXTURE_MS + 100)).await;
            assert!(
                !client.is_finished(),
                "authenticated stream outlives opening deadline"
            );
            peer.write_all(b"late after deadline")
                .await
                .expect("late send");
            let mut late = [0u8; 19];
            peer.read_exact(&mut late).await.expect("late echo");
            assert_eq!(&late, b"late after deadline");
            peer.shutdown().await.expect("app half close");
            client
                .await
                .expect("client task")
                .expect("successful stream");
            server.await.expect("peer closes after final data");
        })
        .await
        .expect("successful MASQUE stream watchdog");
    }

    #[test]
    fn benign_h3_stream_close_accepts_no_error_variants() {
        assert!(benign_h3_stream_close(&anyhow::Error::new(
            H3StreamError::RemoteClosing
        )));
        assert!(benign_h3_stream_close(&anyhow::Error::new(
            H3StreamError::RemoteTerminate {
                code: H3Code::H3_NO_ERROR
            }
        )));
        assert!(benign_h3_stream_close(&anyhow::Error::from(
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof")
        )));
        assert!(!benign_h3_stream_close(&anyhow::Error::new(
            H3ConnectionError::Timeout
        )));
    }

    #[test]
    fn chrome_quic_transport_parameters_reach_the_masque_config() {
        let mut transport = quinn::TransportConfig::default();
        apply_chrome_quic_transport(&mut transport);
        let rendered = format!("{transport:?}");
        assert!(
            rendered.contains("receive_window: 15728640") || rendered.contains("15728640"),
            "{rendered}"
        );
        assert!(rendered.contains("6291456"), "{rendered}");
        assert!(
            rendered.contains("max_concurrent_bidi_streams: 100"),
            "{rendered}"
        );
        assert!(
            rendered.contains("max_concurrent_uni_streams: 103"),
            "{rendered}"
        );
    }

    #[test]
    fn unknown_chrome_selection_refuses_before_masque_transport_config() {
        let settings = RelaySettings {
            browser_profile_id: Some("chrome-158.0.8127.18-unqualified".into()),
            ..RelaySettings::default()
        };
        let error = masque_transport_config(&settings, None)
            .expect_err("unknown profile must not inherit Chrome 157 QUIC parameters");
        assert!(error
            .to_string()
            .contains("unsupported browser profile identity"));
    }

    #[test]
    fn masque_transport_config_rejects_keepalive_not_below_idle_timeout() {
        let settings = RelaySettings {
            masque_keep_alive_interval_ms: 1_000,
            masque_max_idle_timeout_ms: 1_000,
            ..RelaySettings::default()
        };
        let err =
            masque_transport_config(&settings, None).expect_err("invalid keepalive/idle contract");
        assert!(
            err.to_string()
                .contains("relay.masque_keep_alive_interval_ms must be smaller"),
            "{err:#}"
        );
    }

    #[test]
    fn separate_masque_server_preserves_backward_compatible_relay_authority() {
        let settings = RelaySettings {
            server_name: "front.example.test".into(),
            masque_server: Some("203.0.113.10:8443".into()),
            ..RelaySettings::default()
        };
        let authority = masque_transport_authority(&settings).expect("MASQUE authority");
        assert_eq!(authority.authority_host, "front.example.test");
        assert!(authority.send_sni);
    }

    #[test]
    fn explicit_ip_masque_server_name_suppresses_sni() {
        let settings = RelaySettings {
            server_name: "front.example.test".into(),
            masque_server: Some("203.0.113.10:8443".into()),
            masque_server_name: Some("203.0.113.10".into()),
            ..RelaySettings::default()
        };
        let authority = masque_transport_authority(&settings).expect("MASQUE authority");
        assert_eq!(authority.authority_host, "203.0.113.10");
        assert!(!authority.send_sni);
    }

    #[test]
    fn explicit_masque_server_name_wins_over_derived_ip() {
        let settings = RelaySettings {
            server_name: "front.example.test".into(),
            masque_server: Some("203.0.113.10:8443".into()),
            masque_server_name: Some("masque.example.test".into()),
            ..RelaySettings::default()
        };
        let authority = masque_transport_authority(&settings).expect("MASQUE authority");
        assert_eq!(authority.authority_host, "masque.example.test");
        assert!(authority.send_sni);
    }

    #[tokio::test]
    async fn detached_udp_session_control_stays_open() {
        let result = timeout(
            Duration::from_millis(50),
            wait_for_udp_session_close(UdpSessionControl::Detached),
        )
        .await;
        assert!(result.is_err(), "detached UDP session closed unexpectedly");
    }

    #[tokio::test]
    async fn socks_udp_session_control_closes_on_peer_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");
        let client = TcpStream::connect(addr).await.expect("connect client");
        let (server, _) = listener.accept().await.expect("accept server");
        drop(client);

        timeout(
            Duration::from_secs(1),
            wait_for_udp_session_close(UdpSessionControl::SocksControl(server)),
        )
        .await
        .expect("socks UDP session should close after peer disconnect");
    }

    /// The value is the `max_idle_timeout` transport parameter (id 0x01) inside
    /// the QUIC Initial's ClientHello, not the Debug text of `TransportConfig`.
    #[tokio::test]
    async fn chrome_profile_idle_timeout_is_advertised_in_the_quic_initial() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let settings = RelaySettings::default();
        let idle = idle_timeout_in_initial(&settings).await;
        assert_eq!(
            idle, Some(30_000),
            "the Initial must advertise the Chrome profile idle timeout, capped by the operator maximum, got {idle:?}"
        );

        let mut capped = settings.clone();
        capped.masque_max_idle_timeout_ms = 10_000;
        capped.masque_keep_alive_interval_ms = 1_000;
        let idle = idle_timeout_in_initial(&capped).await;
        assert_eq!(
            idle,
            Some(10_000),
            "a shorter operator maximum must shorten the profile, got {idle:?}"
        );

        let mut disabled = settings;
        disabled.masque_max_idle_timeout_ms = 0;
        let idle = idle_timeout_in_initial(&disabled).await;
        assert_eq!(
            idle, None,
            "operator 0 disables the timeout and the profile must not turn it back on, got {idle:?}"
        );

        let under_profile = RelaySettings {
            masque_keep_alive_interval_ms: 20_000,
            ..RelaySettings::default()
        };
        masque_transport_config(&under_profile, None)
            .expect("20000 stays under the 30000 profile timeout");
        let over_profile = RelaySettings {
            masque_keep_alive_interval_ms: 40_000,
            ..RelaySettings::default()
        };
        for err in [
            masque_transport_config(&over_profile, None).expect_err(
                "40000 is below the 120000 operator maximum and still not under the profile",
            ),
            masque_transport_config(&RelaySettings::default(), Some(40_000))
                .expect_err("a soft-wire keep-alive of 40000 is still not under the profile"),
        ] {
            assert!(
                err.to_string()
                    .contains("relay.masque_keep_alive_interval_ms must be smaller"),
                "{err:#}"
            );
        }
    }

    #[test]
    fn idle_timeout_uses_the_profile_under_the_operator_maximum() {
        assert_eq!(advertised_idle_millis(120_000, Some(30_000)), Some(30_000));
        assert_eq!(advertised_idle_millis(10_000, Some(30_000)), Some(10_000));
        assert_eq!(advertised_idle_millis(0, Some(30_000)), None);
        assert_eq!(advertised_idle_millis(120_000, None), Some(120_000));
        assert_eq!(advertised_idle_millis(0, None), None);
    }

    #[tokio::test]
    async fn quic_initial_carries_the_chrome_transport_parameters() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let packet = capture_masque_initial(&RelaySettings::default()).await;
        let parsed = parse_initial_transport(&packet).unwrap_or_else(|err| {
            panic!(
                "{err}; first bytes {:02x?}",
                &packet[..packet.len().min(24)]
            )
        });
        let profile = &aegis_chrome_profile::chrome_stable().quic.transport;
        assert_eq!(parsed.initial_max_data, profile.initial_max_data);
        assert_eq!(
            parsed.initial_max_stream_data_bidi_local,
            profile.initial_max_stream_data
        );
        assert_eq!(
            parsed.initial_max_stream_data_bidi_remote,
            profile.initial_max_stream_data
        );
        assert_eq!(
            parsed.initial_max_stream_data_uni,
            profile.initial_max_stream_data
        );
        assert_eq!(
            parsed.initial_max_streams_bidi,
            profile.initial_max_streams_bidi
        );
        assert_eq!(
            parsed.initial_max_streams_uni,
            profile.initial_max_streams_uni
        );
        assert_eq!(parsed.max_idle_timeout_ms, profile.max_idle_timeout_ms);
        assert_eq!(parsed.max_ack_delay_ms, None);
    }

    async fn idle_timeout_in_initial(settings: &RelaySettings) -> Option<u64> {
        let packet = capture_masque_initial(settings).await;
        parse_initial_idle(&packet).unwrap_or_else(|err| {
            panic!(
                "{err}; first bytes {:02x?}",
                &packet[..packet.len().min(24)]
            )
        })
    }

    async fn capture_masque_initial(settings: &RelaySettings) -> Vec<u8> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let transport = masque_transport_config(settings, None).expect("masque transport config");
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic crypto");
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        client_config.transport_config(transport);
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind sink");
        let server = socket.local_addr().expect("sink addr");
        let mut endpoint = masque_client_endpoint(server, settings).expect("quic client");
        endpoint.set_default_client_config(client_config);
        let connecting = endpoint
            .connect(server, "relay.example.test")
            .expect("start initial");
        let mut buf = vec![0u8; 2048];
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .expect("initial timeout")
            .expect("recv initial");
        drop(connecting);
        endpoint.close(quinn::VarInt::from_u32(0), b"idle probe");
        buf.truncate(n);
        buf
    }

    #[cfg(feature = "chrome-like-quic")]
    #[tokio::test]
    async fn signed_masque_initial_uses_selected_zero_length_source_cid() {
        let mut settings = RelaySettings {
            tls_backend: aegis_core::RelayTlsBackend::Rustls,
            ..Default::default()
        };
        let legacy = capture_masque_initial(&settings).await;
        let legacy_dcid_len = usize::from(legacy[5]);
        let legacy_scid_len = legacy[6 + legacy_dcid_len];
        assert_ne!(legacy_scid_len, 0, "legacy rustls endpoint keeps its CID");

        settings.browser_profile_id =
            Some(aegis_chrome_profile::active_browser_profile_id().to_owned());
        settings.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
        let signed = capture_masque_initial(&settings).await;
        let signed_dcid_len = usize::from(signed[5]);
        let signed_scid_len = signed[6 + signed_dcid_len];
        assert_eq!(signed_scid_len, 0, "Chrome 157 selected endpoint CID");
    }

    /// An unsigned session whose ClientHello is the Chrome QUIC config (the
    /// default backend of a chrome-like-quic build) is shaped by the stable
    /// profile's transport recipe. That rewrite refuses a source CID that
    /// contradicts the recipe, so the production endpoint must carry the
    /// same recipe or `connect` fails before any Initial is sent.
    #[cfg(feature = "chrome-like-quic")]
    #[tokio::test]
    async fn unsigned_chrome_masque_endpoint_carries_the_recipe_its_hello_requires() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let settings = RelaySettings {
            server_name: "localhost".into(),
            ..Default::default()
        };
        assert!(settings.browser_profile_id.is_none());
        assert_eq!(
            settings.tls_backend,
            aegis_core::RelayTlsBackend::ChromeLikeExperimental
        );
        let authority = masque_transport_authority(&settings).expect("authority");
        let mut config =
            super::super::masque_crypto::masque_quic_client_config(&settings, &authority)
                .expect("production Chrome QUIC config");
        config.transport_config(masque_transport_config(&settings, None).expect("transport"));
        let sink = UdpSocket::bind("127.0.0.1:0").await.expect("bind sink");
        let server = sink.local_addr().expect("sink addr");
        let mut endpoint = masque_client_endpoint(server, &settings).expect("quic client");
        endpoint.set_default_client_config(config);
        let connecting = endpoint
            .connect(server, &authority.authority_host)
            .expect("the Chrome QUIC hello accepts the production endpoint");
        let mut buf = vec![0u8; 2048];
        let n = timeout(Duration::from_secs(2), sink.recv(&mut buf))
            .await
            .expect("initial timeout")
            .expect("recv initial");
        drop(connecting);
        endpoint.close(quinn::VarInt::from_u32(0), b"recipe probe");
        assert!(n > 7 && buf[0] & 0x80 != 0, "a long-header Initial");
        let dcid_len = usize::from(buf[5]);
        let scid_len = buf[6 + dcid_len];
        let recipe = &aegis_chrome_profile::chrome_stable().quic.transport;
        assert_eq!(
            Some(scid_len),
            recipe.source_connection_id_length,
            "unsigned Chrome QUIC endpoint CID follows the stable recipe"
        );
    }

    #[derive(Default)]
    struct InitialTransport {
        max_idle_timeout_ms: Option<u64>,
        initial_max_data: Option<u64>,
        initial_max_stream_data_bidi_local: Option<u64>,
        initial_max_stream_data_bidi_remote: Option<u64>,
        initial_max_stream_data_uni: Option<u64>,
        initial_max_streams_bidi: Option<u64>,
        initial_max_streams_uni: Option<u64>,
        max_ack_delay_ms: Option<u64>,
    }

    fn parse_initial_transport(packet: &[u8]) -> Result<InitialTransport, String> {
        transport_from_frames(&decrypt_initial(packet)?)
    }

    fn parse_initial_idle(packet: &[u8]) -> Result<Option<u64>, String> {
        Ok(parse_initial_transport(packet)?.max_idle_timeout_ms)
    }

    fn decrypt_initial(packet: &[u8]) -> Result<Vec<u8>, String> {
        if packet.len() < 7 || packet[0] & 0x80 == 0 {
            return Err(format!("not a long header {:02x?}", packet.first()));
        }
        if packet[1..5] != [0, 0, 0, 1] {
            return Err(format!("version {:02x?}", &packet[1..5]));
        }
        if packet[0] & 0x30 != 0 {
            return Err(format!("not an Initial {:02x}", packet[0]));
        }
        let mut offset = 5usize;
        let dcid_len = *packet.get(offset).ok_or("dcid len")? as usize;
        offset += 1;
        let dcid = packet
            .get(offset..offset + dcid_len)
            .ok_or("dcid")?
            .to_vec();
        offset += dcid_len;
        let scid_len = *packet.get(offset).ok_or("scid len")? as usize;
        offset += 1 + scid_len;
        let (token_len, next) = quic_varint(packet, offset).ok_or("token length")?;
        offset = next + token_len as usize;
        let (payload_len, pn_offset) = quic_varint(packet, offset).ok_or("packet length")?;
        let packet_end = pn_offset + payload_len as usize;
        if packet_end > packet.len() {
            return Err(format!("truncated initial {packet_end} > {}", packet.len()));
        }
        let sample = packet
            .get(pn_offset + 4..pn_offset + 20)
            .ok_or("header-protection sample")?;
        let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .ok_or("aes-128-gcm")?
            .quic_suite()
            .ok_or("quic suite")?;
        let keys = suite.keys(&dcid, rustls::Side::Client, rustls::quic::Version::V1);
        let mut first = packet[0];
        let mut pn_bytes = [0u8; 4];
        pn_bytes.copy_from_slice(
            packet
                .get(pn_offset..pn_offset + 4)
                .ok_or("packet number")?,
        );
        keys.local
            .header
            .decrypt_in_place(sample, &mut first, &mut pn_bytes)
            .map_err(|err| format!("header protection {err}"))?;
        let pn_len = usize::from(first & 0x03) + 1;
        let mut pn = 0u64;
        for byte in &pn_bytes[..pn_len] {
            pn = (pn << 8) | u64::from(*byte);
        }
        let mut aad = Vec::with_capacity(pn_offset + pn_len);
        aad.push(first);
        aad.extend_from_slice(&packet[1..pn_offset]);
        aad.extend_from_slice(&pn_bytes[..pn_len]);
        let mut body = packet[pn_offset + pn_len..packet_end].to_vec();
        let plain = keys
            .local
            .packet
            .decrypt_in_place(pn, &aad, &mut body)
            .map_err(|err| format!("initial aead {err} pn={pn} pn_len={pn_len}"))?;
        Ok(plain.to_vec())
    }

    fn transport_from_frames(payload: &[u8]) -> Result<InitialTransport, String> {
        let mut offset = 0usize;
        let mut pieces = Vec::new();
        while offset < payload.len() {
            let (kind, next) = quic_varint(payload, offset).ok_or("frame type")?;
            offset = next;
            match kind {
                0x00 | 0x01 => {}
                0x02 | 0x03 => offset = skip_ack(payload, offset, kind == 0x03)?,
                0x06 => {
                    let (crypto_off, next) = quic_varint(payload, offset).ok_or("crypto offset")?;
                    let (len, next) = quic_varint(payload, next).ok_or("crypto length")?;
                    let end = next + len as usize;
                    pieces.push((
                        crypto_off,
                        payload.get(next..end).ok_or("crypto data")?.to_vec(),
                    ));
                    offset = end;
                }
                other => return Err(format!("unparsed frame {other:#x}")),
            }
        }
        pieces.sort_by_key(|(off, _)| *off);
        let mut crypto = Vec::new();
        for (off, data) in pieces {
            if off as usize != crypto.len() {
                return Err(format!("crypto gap at {off}"));
            }
            crypto.extend(data);
        }
        if crypto.is_empty() {
            return Err("initial has no CRYPTO frame".into());
        }
        transport_from_client_hello(&crypto)
    }

    fn skip_ack(payload: &[u8], mut offset: usize, ecn: bool) -> Result<usize, String> {
        let (_, next) = quic_varint(payload, offset).ok_or("ack largest")?;
        let (_, next) = quic_varint(payload, next).ok_or("ack delay")?;
        let (ranges, next) = quic_varint(payload, next).ok_or("ack ranges")?;
        let (_, mut next) = quic_varint(payload, next).ok_or("ack first range")?;
        for _ in 0..ranges {
            let (_, gap) = quic_varint(payload, next).ok_or("ack gap")?;
            let (_, range) = quic_varint(payload, gap).ok_or("ack range")?;
            next = range;
        }
        offset = next;
        if ecn {
            for _ in 0..3 {
                let (_, next) = quic_varint(payload, offset).ok_or("ack ecn")?;
                offset = next;
            }
        }
        Ok(offset)
    }

    fn transport_from_client_hello(message: &[u8]) -> Result<InitialTransport, String> {
        if message.first().copied() != Some(1) {
            return Err(format!("handshake {:02x?}", message.first().copied()));
        }
        if message.len() < 4 {
            return Err("handshake header".into());
        }
        let hs_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
        let body = message.get(4..4 + hs_len).ok_or("handshake truncated")?;
        let mut offset = 34usize;
        let session = usize::from(*body.get(offset).ok_or("session id")?);
        offset += 1 + session;
        let suites = u16::from_be_bytes(
            body.get(offset..offset + 2)
                .ok_or("cipher suites")?
                .try_into()
                .unwrap(),
        ) as usize;
        offset += 2 + suites;
        let compression = usize::from(*body.get(offset).ok_or("compression")?);
        offset += 1 + compression;
        let ext_len = u16::from_be_bytes(
            body.get(offset..offset + 2)
                .ok_or("extensions")?
                .try_into()
                .unwrap(),
        ) as usize;
        offset += 2;
        let ext_end = offset + ext_len;
        if ext_end > body.len() {
            return Err("extensions truncated".into());
        }
        while offset + 4 <= ext_end {
            let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            offset += 4;
            let data = body.get(offset..offset + len).ok_or("extension")?;
            offset += len;
            if kind == 57 {
                return transport_from_parameters(data);
            }
        }
        Err("ClientHello has no QUIC transport parameters".into())
    }

    fn transport_from_parameters(data: &[u8]) -> Result<InitialTransport, String> {
        let mut offset = 0usize;
        let mut parsed = InitialTransport::default();
        while offset < data.len() {
            let (id, next) = quic_varint(data, offset).ok_or("transport parameter id")?;
            let (len, next) = quic_varint(data, next).ok_or("transport parameter length")?;
            let end = next + len as usize;
            let value = data.get(next..end).ok_or("transport parameter value")?;
            let varint = |name: &str| -> Result<u64, String> {
                let (parsed, consumed) = quic_varint(value, 0).ok_or_else(|| name.to_string())?;
                if consumed != value.len() {
                    return Err(format!("{name} is not one varint"));
                }
                Ok(parsed)
            };
            match id {
                0x01 => parsed.max_idle_timeout_ms = Some(varint("max_idle_timeout")?),
                0x04 => parsed.initial_max_data = Some(varint("initial_max_data")?),
                0x05 => {
                    parsed.initial_max_stream_data_bidi_local =
                        Some(varint("initial_max_stream_data_bidi_local")?)
                }
                0x06 => {
                    parsed.initial_max_stream_data_bidi_remote =
                        Some(varint("initial_max_stream_data_bidi_remote")?)
                }
                0x07 => {
                    parsed.initial_max_stream_data_uni =
                        Some(varint("initial_max_stream_data_uni")?)
                }
                0x08 => parsed.initial_max_streams_bidi = Some(varint("initial_max_streams_bidi")?),
                0x09 => parsed.initial_max_streams_uni = Some(varint("initial_max_streams_uni")?),
                0x0b => parsed.max_ack_delay_ms = Some(varint("max_ack_delay")?),
                _ => {}
            }
            offset = end;
        }
        Ok(parsed)
    }

    fn quic_varint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
        let first = *data.get(offset)?;
        let len = 1usize << (first >> 6);
        let bytes = data.get(offset..offset + len)?;
        let mut raw = 0u64;
        for byte in bytes {
            raw = (raw << 8) | u64::from(*byte);
        }
        let value = raw & ((1u64 << (8 * len - 2)) - 1);
        Some((value, offset + len))
    }
}
