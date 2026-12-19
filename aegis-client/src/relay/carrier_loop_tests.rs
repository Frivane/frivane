//! Loopback loops for the carriers that were still only unit-tested:
//! own HTTPS bridge, web-response, and enrolled QUIC.
//!
//! Each stands up the real component, carries a TCP stream and a UDP
//! datagram, then a reset of the preferred direct pin moves both onto that
//! component. After the cooldown one trial finds the direct pin open again.

use super::carrier_failover::{inspect, set_test_network};
use super::carrier_failover_tests::{Fault, FaultProxy};
use crate::carrier::local_auth_tests::{toml_path, Harness, IdentityFixture};
use aegis_core::brain::carrier_failover::{CarrierFailoverSettings, NetworkKey};
use aegis_core::carrier_program::{
    BridgeDeclaration, CarrierChannel, CarrierProgramSettings, CarrierRoute,
    WebResponseDeclaration, SECURE_QUIC_AUTHORITY,
};
use aegis_core::web_response_profile::WebResponseSettings;
use aegis_core::{RelayEndpointSettings, RelaySettings, RelayTlsBackend, TunnelTransportFamily};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const COOLDOWN_MS: u64 = 800;

struct UdpForward {
    retries: Arc<AtomicUsize>,
    address: SocketAddr,
    packets: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpForward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl UdpForward {
    async fn start(upstream: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let packets = Arc::new(AtomicUsize::new(0));
        let seen = packets.clone();
        let retries = Arc::new(AtomicUsize::new(0));
        let retry_count = retries.clone();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            let mut client = None;
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                if from == upstream {
                    if length >= 5 && buffer[0] & 0xb0 == 0xb0 && buffer[1..5] == 1u32.to_be_bytes()
                    {
                        retry_count.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some(client) = client {
                        let _ = socket.send_to(&buffer[..length], client).await;
                    }
                } else {
                    client = Some(from);
                    seen.fetch_add(1, Ordering::SeqCst);
                    let _ = socket.send_to(&buffer[..length], upstream).await;
                }
            }
        });
        Self {
            address,
            retries,
            packets,
            task,
        }
    }

    fn packets(&self) -> usize {
        self.packets.load(Ordering::SeqCst)
    }
}

/// Client → server is immediate. Server → client is held to `bytes_per_sec`,
/// so a response that is already in the server send buffer still arrives
/// slowly enough to outlive a one-shot write timeout. ACKs keep flowing,
/// which is the opposite of a blackhole.
struct PacedUdp {
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for PacedUdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PacedUdp {
    async fn start(upstream: SocketAddr, bytes_per_sec: u64) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let std_socket = socket.into_std().unwrap();
        let sock = socket2::Socket::from(std_socket);
        // A burst from the server must sit in the socket until the pace loop
        // reads it. The kernel caps this at rmem_max; the loop reads whenever
        // it is not releasing a datagram.
        let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = sock.set_nonblocking(true);
        let socket = UdpSocket::from_std(std::net::UdpSocket::from(sock)).unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_535];
            let mut client = None;
            let mut outbound: VecDeque<Vec<u8>> = VecDeque::new();
            let mut next = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(next), if !outbound.is_empty() => {
                        if let Some(packet) = outbound.pop_front() {
                            if let Some(peer) = client {
                                let _ = socket.send_to(&packet, peer).await;
                            }
                            let gap_us = (packet.len() as u128).saturating_mul(1_000_000)
                                / u128::from(bytes_per_sec.max(1));
                            let gap_us = u64::try_from(gap_us.max(1)).unwrap_or(u64::MAX);
                            next = tokio::time::Instant::now() + Duration::from_micros(gap_us);
                        }
                    }
                    result = socket.recv_from(&mut buffer) => {
                        let Ok((length, from)) = result else {
                            return;
                        };
                        if from == upstream {
                            if outbound.is_empty() {
                                next = tokio::time::Instant::now();
                            }
                            outbound.push_back(buffer[..length].to_vec());
                        } else {
                            client = Some(from);
                            let _ = socket.send_to(&buffer[..length], upstream).await;
                        }
                    }
                }
            }
        });
        Self { address, task }
    }
}

struct Owned(tokio::task::JoinHandle<()>);
impl Drop for Owned {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Default QUIC ingress shares the TCP port number. Under the parallel suite a
/// neighbour may already hold that UDP port; only that refusal takes a new port.
async fn start_server(config: aegis_server::config::ServerConfig) -> (SocketAddr, Owned) {
    config.validate_auth_tokens().unwrap();
    for attempt in 1..=5 {
        let (ready, address) = tokio::sync::oneshot::channel();
        let (result, outcome) = tokio::sync::oneshot::channel();
        let attempt_config = config.clone();
        let task = Owned(tokio::spawn(async move {
            let run = aegis_server::run_server_with_bound_ready_and_shutdown(
                attempt_config,
                ready,
                std::future::pending(),
            );
            let refusal = run.await.err().map(|error| format!("{error:#}"));
            let _ = result.send(refusal.unwrap_or_else(|| "ended".into()));
        }));
        let bound = tokio::time::timeout(Duration::from_secs(5), address).await;
        match bound.expect("server ready") {
            Ok(address) => return (address, task),
            Err(_) => {
                let refusal = outcome.await.unwrap_or_default();
                let taken = refusal.contains("phase=udp_bind io_kind=Some(AddrInUse)");
                assert!(taken && attempt < 5, "server bound: {refusal}");
            }
        }
    }
    unreachable!("the last attempt asserts")
}

fn direct_config(fixture: &IdentityFixture) -> String {
    format!(
        "listen = '127.0.0.1:0'\ncert = {}\nkey = {}\nfallback = 'close'\n\
         [limits]\nread_timeout_ms = 5000\nwrite_timeout_ms = 5000\nshutdown_grace_ms = 2000\n\
         [target_policy]\nprofile = 'full_vpn_egress'\nallow_local_network = true\n[rate_limit]\nenabled = false\n\
         [transport]\nquic_required = false\n[transport.inner_tls]\ncert = {}\nkey = {}\n\
         client_ca = {}\nallowed_client_sha256 = ['{}']\nhandshake_timeout_ms = 3000\n\
         idle_timeout_ms = 8000\n",
        toml_path(&fixture.outer_ca),
        toml_path(&fixture.outer_key),
        toml_path(&fixture.directory.path().join("inner.test.pem")),
        toml_path(&fixture.directory.path().join("inner.test.key")),
        toml_path(&fixture.directory.path().join("inner-ca.pem")),
        fixture.client_digest,
    )
}

fn endpoint(address: SocketAddr) -> RelayEndpointSettings {
    RelayEndpointSettings {
        server: address.to_string(),
        server_name: "site.test".into(),
        masque_server: None,
        masque_server_name: None,
    }
}

fn failover() -> CarrierFailoverSettings {
    CarrierFailoverSettings {
        base_cooldown_ms: COOLDOWN_MS,
        max_cooldown_ms: 60_000,
        degraded_threshold: 1,
        liveness_interval_ms: 250,
        liveness_timeout_ms: 3_000,
        collapse_rtt_ms: 500,
        max_networks: 4,
        persistent_network_salt: false,
    }
}

fn client(fixture: &IdentityFixture, failover: Option<CarrierFailoverSettings>) -> RelaySettings {
    let mut relay = RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "site.test".into(),
        auth_token: String::new(),
        ca_cert: Some(fixture.outer_ca.clone()),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
        tls_backend: RelayTlsBackend::Rustls,
        connect_timeout_ms: 2_500,
        inner_tls: Some(fixture.client.clone()),
        carrier_failover: failover,
        ..RelaySettings::default()
    };
    relay.auth_token.clear();
    relay
}

async fn tcp_round_trip(relay: &RelaySettings, payload: &[u8]) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dial_mark = super::test_dial_mark();
    let target = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        socket.write_all(&received).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None)
            .await
            .unwrap();
    });
    app.write_all(payload).await.unwrap();
    app.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(12), app.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
    tokio::time::timeout(Duration::from_secs(12), session)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), target)
        .await
        .unwrap()
        .unwrap();
    // Only dials since the target bound its port: the log is process-wide
    // and an ephemeral port can be reused from an earlier test's relay.
    let suffix = format!(":{port}");
    let dials = super::TEST_DIAL_LOG
        .lock()
        .unwrap()
        .get(dial_mark..)
        .map_or(0, |rest| {
            rest.iter().filter(|dial| dial.ends_with(&suffix)).count()
        });
    assert_eq!(dials, 0, "destination dialed outside the tunnel");
}

async fn udp_round_trip(relay: &RelaySettings, payload: &[u8]) {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let echo = tokio::spawn(async move {
        let mut buffer = vec![0; 2048];
        let (length, from) = target.recv_from(&mut buffer).await.unwrap();
        target.send_to(&buffer[..length], from).await.unwrap();
    });
    let (outbound, rx) = tokio::sync::mpsc::channel(2);
    let (tx, mut inbound) = tokio::sync::mpsc::channel(2);
    outbound.send(payload.to_vec()).await.unwrap();
    let settings = relay.clone();
    let flow = tokio::spawn(async move {
        super::run_relay_udp_flow(&settings, "127.0.0.1", port, rx, tx).await
    });
    // The sender stays open until the reply arrives. Closing it finishes the
    // send half, and that select cancels the read before the echo returns.
    let reply = tokio::time::timeout(Duration::from_secs(12), inbound.recv())
        .await
        .expect("udp reply timed out");
    let reply = match reply {
        Some(packet) => packet,
        None => {
            let ended = tokio::time::timeout(Duration::from_secs(2), flow)
                .await
                .expect("udp flow hung after closing the reply channel");
            panic!("udp flow ended without a datagram: {ended:?}");
        }
    };
    assert_eq!(reply.payload, payload);
    drop(outbound);
    tokio::time::timeout(Duration::from_secs(12), flow)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), echo)
        .await
        .unwrap()
        .unwrap();
}

/// Preferred direct pin, then the component under test. A reset of the direct
/// pin must move TCP and UDP onto it; one later trial must move them back.
async fn switch_and_return(
    mut relay: RelaySettings,
    direct: &FaultProxy,
    component_uses: impl Fn() -> usize,
) {
    relay.carrier_failover = Some(failover());
    relay.validate_inner_tls_transport().unwrap();
    set_test_network(&relay, NetworkKey::UNKNOWN);

    tcp_round_trip(&relay, b"tcp-direct").await;
    udp_round_trip(&relay, b"udp-direct").await;
    assert_eq!(direct.forwarded(), 2, "both healthy flows stay on direct");
    let component_before = component_uses();
    assert_eq!(
        component_before, 0,
        "fallback component is idle while direct works"
    );

    direct.set(Fault::ResetAfterClientHello).await;
    tcp_round_trip(&relay, b"tcp-next").await;
    udp_round_trip(&relay, b"udp-next").await;
    assert!(
        component_uses() > component_before,
        "TCP and UDP did not reach the next carrier"
    );
    assert_eq!(
        direct.forwarded(),
        2,
        "blocked direct pin forwarded nothing new"
    );
    assert!(direct.resets() >= 1);
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(1)
    );

    // Still reset when the cooldown ends: one trial, then the fallback again.
    tokio::time::sleep(Duration::from_millis(COOLDOWN_MS + 100)).await;
    let resets_before_trial = direct.resets();
    tcp_round_trip(&relay, b"tcp-trial-fail").await;
    assert!(
        direct.resets() > resets_before_trial,
        "recovery trial did not run"
    );
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(1)
    );

    direct.set(Fault::Pass).await;
    tokio::time::sleep(Duration::from_millis(COOLDOWN_MS * 2 + 200)).await;
    tcp_round_trip(&relay, b"tcp-back").await;
    udp_round_trip(&relay, b"udp-back").await;
    assert!(
        direct.forwarded() >= 4,
        "trial return did not bring both flows back"
    );
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(0)
    );
}

#[tokio::test]
async fn https_bridge_carries_tcp_and_udp_and_returns_after_one_trial() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut direct_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    direct_cfg.auth_token.clear();
    let (direct_address, _direct) = start_server(direct_cfg).await;
    let direct = FaultProxy::start(direct_address).await;

    let mut bridge_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    bridge_cfg.auth_token.clear();
    let credential = fixture.directory.path().join("bridge-credential");
    aegis_core::secret_file::write_private_new(&credential, &[b'b'; 64]).unwrap();
    let policy = aegis_core::https_bridge::ClientSettings {
        authority: "site.test".into(),
        path: "/private/stream".into(),
        enrollment_path: "/private/enroll".into(),
        credential_file: credential,
    };
    bridge_cfg.transport.https_bridge = Some(aegis_core::https_bridge::ServerSettings {
        carrier: policy.clone(),
        site_html: "<!doctype html><title>Owned site</title>".into(),
    });
    let (bridge_address, _bridge) = start_server(bridge_cfg).await;
    let bridge = FaultProxy::start(bridge_address).await;

    let mut relay = client(&fixture, None);
    relay.https_bridge = Some(policy.clone());
    relay.endpoints = vec![endpoint(direct.address()), endpoint(bridge.address())];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::OwnHttpsBridge,
                endpoint_index: 1,
            },
        ],
        bridge: Some(BridgeDeclaration {
            authority: policy.authority,
            path: policy.path,
            enrollment_path: policy.enrollment_path,
        }),
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    switch_and_return(relay, &direct, || bridge.forwarded()).await;
}

#[tokio::test]
async fn web_response_carries_tcp_and_udp_and_returns_after_one_trial() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut harness = Harness::new(&fixture, 8_000).await.unwrap();
    let mut direct_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    direct_cfg.auth_token.clear();
    let (direct_address, _direct) = start_server(direct_cfg).await;
    let direct = FaultProxy::start(direct_address).await;

    let web = WebResponseSettings {
        tcp_rotation: Default::default(),
        authority: "site.test".into(),
        descriptor_path: "/private/descriptor".into(),
        allowed_ingress_ips: vec!["127.0.0.1".parse().unwrap()],
        credential_file: fixture.admission_file.clone(),
    };
    let mut relay = client(&fixture, None);
    relay.web_response = Some(web.clone());
    relay.endpoints = vec![endpoint(direct.address()), endpoint(harness.bootstrap())];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::WebResponse,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: Some(WebResponseDeclaration {
            fetch_post: None,
            authority: web.authority,
            descriptor_path: web.descriptor_path,
            allowed_ingress_ips: web.allowed_ingress_ips,
        }),
        ech_scope: None,
        fronted_ech_authority: None,
    });
    switch_and_return(relay, &direct, || harness.accepts()).await;
    harness.finish().await.unwrap();
}

#[tokio::test]
async fn enrolled_quic_carries_tcp_and_udp_and_returns_after_one_trial() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut direct_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    direct_cfg.auth_token.clear();
    let (direct_address, _direct) = start_server(direct_cfg).await;
    let direct = FaultProxy::start(direct_address).await;

    let mut quic_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    quic_cfg.auth_token.clear();
    quic_cfg.transport.quic_required = true;
    quic_cfg.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    let (quic_address, _quic) = start_server(quic_cfg).await;
    let quic = UdpForward::start(quic_address).await;

    let mut relay = client(&fixture, None);
    relay.endpoints = vec![endpoint(direct.address()), endpoint(quic.address)];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    switch_and_return(relay, &direct, || quic.packets()).await;
}

/// A local application that resets its connection while the target is still
/// sending ends that session with an error, but the enrolled QUIC connection
/// stays up. Only a failed QUIC connection is a carrier failure. Before, the
/// driver took the closed local half for one and remembered a SessionReset,
/// which degrades a healthy carrier on every cancelled download.
#[tokio::test]
async fn enrolled_quic_local_reset_is_not_remembered_as_a_carrier_failure() {
    use aegis_core::brain::carrier_failover::CarrierSignal;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut direct_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    direct_cfg.auth_token.clear();
    let (direct_address, _direct) = start_server(direct_cfg).await;
    let direct = FaultProxy::start(direct_address).await;
    let mut quic_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    quic_cfg.auth_token.clear();
    quic_cfg.transport.quic_required = true;
    quic_cfg.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    let (quic_address, _quic) = start_server(quic_cfg).await;

    let mut relay = client(&fixture, Some(failover()));
    relay.endpoints = vec![endpoint(direct.address()), endpoint(quic_address)];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    relay.validate_inner_tls_transport().unwrap();
    set_test_network(&relay, NetworkKey::UNKNOWN);
    direct.set(Fault::ResetAfterClientHello).await;
    tcp_round_trip(&relay, b"tcp-to-quic").await;
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(1)
    );
    let before = inspect(&relay, |controller| {
        controller.last_signal(NetworkKey::UNKNOWN, 1)
    });
    assert_ne!(before, Some(CarrierSignal::SessionReset));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let chunk = vec![0x5a; 16 * 1024];
        while socket.write_all(&chunk).await.is_ok() {}
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None).await
    });
    let mut received = 0usize;
    let mut buffer = vec![0u8; 64 * 1024];
    while received < 256 * 1024 {
        let n = tokio::time::timeout(Duration::from_secs(12), app.read(&mut buffer))
            .await
            .expect("target bytes through QUIC")
            .unwrap();
        assert!(n > 0, "the carrier ended before the reset");
        received += n;
    }
    // The application resets while the target keeps the QUIC stream busy.
    app.set_zero_linger().unwrap();
    drop(app);
    let ended = tokio::time::timeout(Duration::from_secs(12), session)
        .await
        .expect("session ends after the local reset")
        .unwrap();
    assert!(
        ended.is_err(),
        "a local reset ends the session with an error"
    );
    assert_ne!(
        inspect(&relay, |controller| {
            controller.last_signal(NetworkKey::UNKNOWN, 1)
        }),
        Some(CarrierSignal::SessionReset),
        "a local reset was remembered against the healthy QUIC carrier"
    );
    target.abort();
}

/// 384 KiB at 64 KiB/s takes 6s. The server write timeout is 3s. A drain that
/// starts one deadline at `finish()` drops the connection while the tail is
/// still unacked. A drain that treats the timeout as silence survives,
/// because each paced datagram is acknowledged inside that window. A 64 KiB
/// datagram at this rate is released 1s after the previous one.
const PACED_ECHO_BYTES: usize = 384 * 1024;
const PACED_ECHO_RATE: u64 = 64 * 1024;
const PACED_WRITE_TIMEOUT_MS: u64 = 3_000;

#[tokio::test]
async fn paced_enrolled_quic_finishes_the_echo_after_the_write_timeout() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut direct_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    direct_cfg.auth_token.clear();
    let (direct_address, _direct) = start_server(direct_cfg).await;
    let direct = FaultProxy::start(direct_address).await;
    direct.set(Fault::ResetAfterClientHello).await;

    let mut quic_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    quic_cfg.auth_token.clear();
    quic_cfg.transport.quic_required = true;
    quic_cfg.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    quic_cfg.limits.write_timeout_ms = PACED_WRITE_TIMEOUT_MS;
    if let Some(inner) = quic_cfg.transport.inner_tls.as_mut() {
        inner.idle_timeout_ms = 30_000;
    }
    let (quic_address, _quic) = start_server(quic_cfg).await;
    let paced = PacedUdp::start(quic_address, PACED_ECHO_RATE).await;

    let mut relay = client(&fixture, Some(bench_failover()));
    relay.endpoints = vec![endpoint(direct.address()), endpoint(paced.address)];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    prime_fallback(&relay).await;

    let payload = vec![0x5Au8; PACED_ECHO_BYTES];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected = payload.clone();
    let target = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), expected.len(), "target saw a short upload");
        socket.write_all(&received).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        app.set_nodelay(true).unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None).await
    });
    let started = Instant::now();
    app.write_all(&payload).await.unwrap();
    app.shutdown().await.unwrap();
    let mut received = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(20), app.read_to_end(&mut received)).await;
    let read = match read {
        Ok(read) => read,
        Err(_) => panic!(
            "paced echo timed out after {} of {} bytes",
            received.len(),
            payload.len()
        ),
    };
    if let Err(error) = read {
        panic!(
            "paced echo read failed after {} of {} bytes: {error}",
            received.len(),
            payload.len()
        );
    }
    let elapsed = started.elapsed();
    assert!(
        received.len() == payload.len() && received == payload,
        "paced enrolled QUIC delivered {} of {} bytes in {elapsed:?}",
        received.len(),
        payload.len()
    );
    assert!(
        elapsed > Duration::from_millis(PACED_WRITE_TIMEOUT_MS),
        "paced echo finished in {elapsed:?}, under the {PACED_WRITE_TIMEOUT_MS} ms write timeout"
    );
    let ended = tokio::time::timeout(Duration::from_secs(8), session)
        .await
        .expect("enrolled QUIC session did not end")
        .expect("session task panicked");
    assert!(ended.is_ok(), "enrolled QUIC session ended with {ended:?}");
    target.await.expect("echo target panicked");
    println!(
        "paced-enrolled-quic bytes={} elapsed_ms={} write_timeout_ms={PACED_WRITE_TIMEOUT_MS}",
        received.len(),
        elapsed.as_millis()
    );
}

/// Client writes, half-closes, and reads the echo to the end. The enrolled
/// server stays up for that whole read. Relay copy, H3 CONNECT and the
/// response drain must not close the stream before the reply is delivered.
#[tokio::test]
async fn enrolled_quic_half_close_reads_the_whole_echo() {
    let received = enrolled_half_close_echo(false)
        .await
        .expect("half-close echo");
    assert_eq!(
        received.as_slice(),
        HALF_CLOSE_ECHO,
        "enrolled QUIC delivered {} of {} bytes after half-close",
        received.len(),
        HALF_CLOSE_ECHO.len()
    );
}

/// Dropping the enrolled server at echo shutdown is the loss stand's last
/// iteration: `Owned` aborts the server task, and the client does not get
/// the reply. Holding that task delivers it (`enrolled_quic_half_close_reads_the_whole_echo`).
#[tokio::test]
async fn dropping_the_enrolled_server_at_echo_shutdown_cuts_the_reply() {
    match enrolled_half_close_echo(true).await {
        Ok(received) => assert!(
            received.len() < HALF_CLOSE_ECHO.len(),
            "dropping the server at echo shutdown still delivered {} bytes",
            received.len()
        ),
        Err(error) => assert!(
            error.contains("timed out") || error.contains("failed after"),
            "{error}"
        ),
    }
}

const HALF_CLOSE_ECHO: &[u8] = &[0x5A; 32 * 1024];

/// `abort_at_echo_shutdown` drops the enrolled server at the same moment the
/// loss stand used to return: the echo target has shut its write side, and
/// the client has not read the reply yet.
async fn enrolled_half_close_echo(abort_at_echo_shutdown: bool) -> Result<Vec<u8>, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut direct_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    direct_cfg.auth_token.clear();
    let (direct_address, _direct) = start_server(direct_cfg).await;
    let direct = FaultProxy::start(direct_address).await;
    direct.set(Fault::ResetAfterClientHello).await;
    let (quic_address, quic) = start_server(enrolled_quic_config(&fixture)).await;

    let mut relay = client(&fixture, Some(bench_failover()));
    relay.endpoints = vec![endpoint(direct.address()), endpoint(quic_address)];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    prime_fallback(&relay).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        socket.write_all(&received).await.unwrap();
        socket.shutdown().await.unwrap();
        let _ = shutdown_tx.send(());
        std::future::pending::<()>().await
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        app.set_nodelay(true).unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None).await
    });
    app.write_all(HALF_CLOSE_ECHO).await.unwrap();
    app.shutdown().await.unwrap();
    shutdown_rx.await.expect("echo shutdown");
    let server = if abort_at_echo_shutdown {
        drop(quic);
        None
    } else {
        Some(quic)
    };
    let budget = if abort_at_echo_shutdown {
        Duration::from_secs(2)
    } else {
        Duration::from_secs(8)
    };
    let mut received = Vec::new();
    let read = tokio::time::timeout(budget, app.read_to_end(&mut received)).await;
    let read = match read {
        Ok(Ok(_)) => Ok(received),
        Ok(Err(error)) => Err(format!(
            "half-close echo read failed after {} of {} bytes: {error}",
            received.len(),
            HALF_CLOSE_ECHO.len()
        )),
        Err(_) => Err(format!(
            "half-close echo timed out after {} of {} bytes",
            received.len(),
            HALF_CLOSE_ECHO.len()
        )),
    };
    if read.is_ok() && !abort_at_echo_shutdown {
        let ended = tokio::time::timeout(Duration::from_secs(8), session)
            .await
            .expect("enrolled QUIC session did not end")
            .expect("session task panicked");
        assert!(ended.is_ok(), "enrolled QUIC session ended with {ended:?}");
    }
    echo.abort();
    drop(server);
    read
}

fn report_carrier(name: &str, kind: &str, bytes: usize, elapsed: Duration) {
    let us = elapsed.as_micros().max(1);
    let per_sec = (bytes as u128) * 1_000_000 / us;
    println!("carrier={name} kind={kind} bytes={bytes} elapsed_us={us} bytes_per_sec={per_sec}");
}

const BULK_BYTES: usize = 16 * 1024 * 1024;

async fn start_watched(
    config: aegis_server::config::ServerConfig,
) -> (
    SocketAddr,
    Owned,
    aegis_server::phase_witness::ServerPhaseWitness,
) {
    config.validate_auth_tokens().unwrap();
    let witness = aegis_server::phase_witness::ServerPhaseWitness::default();
    let (ready, address) = tokio::sync::oneshot::channel();
    let watched = witness.clone();
    let task = Owned(tokio::spawn(async move {
        let _ = aegis_server::run_server_with_bound_ready_shutdown_and_witness(
            config,
            ready,
            std::future::pending(),
            watched,
        )
        .await;
    }));
    let address = tokio::time::timeout(Duration::from_secs(5), address)
        .await
        .expect("server ready")
        .expect("server bound");
    (address, task, witness)
}

fn report_client_marks(name: &str) {
    let mut previous = 0u128;
    for (phase, us) in super::secure::phase_marks::marks() {
        let delta = us.saturating_sub(previous);
        println!("carrier={name} side=client phase={phase} elapsed_us={us} delta_us={delta}");
        previous = us;
    }
}

fn report_server(name: &str, witness: &aegis_server::phase_witness::ServerPhaseWitness) {
    let snapshot = witness.snapshot();
    let base = snapshot.iter().find_map(|phase| {
        if phase.phase == "tcp_accepted" {
            phase.first_elapsed_us
        } else {
            None
        }
    });
    for phase in &snapshot {
        let Some(us) = phase.first_elapsed_us else {
            continue;
        };
        let delta = base.map(|start| us.saturating_sub(start)).unwrap_or(us);
        println!(
            "carrier={name} side=server phase={} elapsed_us={us} delta_us={delta} observations={}",
            phase.phase, phase.observations
        );
    }
}

struct Split {
    setup: Duration,
    /// Wall time until the echo target has the whole payload.
    upload: Duration,
    transfer: Duration,
}

struct Sample {
    setup: Duration,
    echo: Duration,
    bulk_setup: Duration,
    bulk_bytes: usize,
    bulk: Duration,
}

/// Establishment ends when the carrier stamps `ready` (inner open accepted,
/// before application bytes). The transfer timer starts only after that.
async fn split_transfer(relay: &RelaySettings, payload: &[u8]) -> Split {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dial_mark = super::test_dial_mark();
    let (upload_tx, upload_rx) = tokio::sync::oneshot::channel();
    // `AEGIS_CARRIER_ECHO=stream` echoes each chunk as it arrives, so the
    // printed bulk rate is one direction of a full-duplex transfer, the same
    // accounting as iperf. Unset, the reflector reads the whole payload and
    // then writes it back.
    let stream_echo = std::env::var("AEGIS_CARRIER_ECHO").as_deref() == Ok("stream");
    let target = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        // The reflector is the bench, not the carrier. Nagle here would
        // hold the echo's FIN for a delayed ACK and hide the carrier time.
        socket.set_nodelay(true).unwrap();
        if stream_echo {
            let (mut read_half, mut write_half) = socket.into_split();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = read_half.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                write_half.write_all(&buf[..n]).await.unwrap();
            }
            let _ = upload_tx.send(Instant::now());
            write_half.shutdown().await.unwrap();
        } else {
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await.unwrap();
            let _ = upload_tx.send(Instant::now());
            socket.write_all(&received).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        app.set_nodelay(true).unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    super::secure::phase_marks::clear();
    let settings = relay.clone();
    let started = Instant::now();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None)
            .await
            .unwrap();
    });
    let setup = loop {
        if super::secure::phase_marks::marks()
            .iter()
            .any(|(phase, _)| *phase == "ready")
        {
            break started.elapsed();
        }
        if started.elapsed() > Duration::from_secs(20) {
            panic!(
                "carrier setup did not finish: {:?}",
                super::secure::phase_marks::marks()
            );
        }
        tokio::time::sleep(Duration::from_micros(200)).await;
    };
    let transfer_started = Instant::now();
    if stream_echo {
        // The application has to read while it writes. A full payload is
        // larger than the socket buffer, so write-all-then-read deadlocks
        // against a reflector that echoes immediately.
        let (mut app_read, mut app_write) = app.into_split();
        let outbound = payload.to_vec();
        let writer = tokio::spawn(async move {
            app_write.write_all(&outbound).await.unwrap();
            app_write.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(180),
            app_read.read_to_end(&mut received),
        )
        .await
        .expect("application echo")
        .unwrap();
        writer.await.unwrap();
        assert_eq!(received, payload);
    } else {
        app.write_all(payload).await.unwrap();
        app.shutdown().await.unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(180), app.read_to_end(&mut received))
            .await
            .expect("application echo")
            .unwrap();
        assert_eq!(received, payload);
    }
    let transfer = transfer_started.elapsed();
    let upload = upload_rx
        .await
        .expect("target recorded the upload")
        .saturating_duration_since(transfer_started);
    tokio::time::timeout(Duration::from_secs(30), session)
        .await
        .expect("session ended")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), target)
        .await
        .expect("target ended")
        .unwrap();
    // Only dials since the target bound its port, as in `tcp_round_trip`.
    let suffix = format!(":{port}");
    let dials = super::TEST_DIAL_LOG
        .lock()
        .unwrap()
        .get(dial_mark..)
        .map_or(0, |rest| {
            rest.iter().filter(|dial| dial.ends_with(&suffix)).count()
        });
    assert_eq!(dials, 0, "destination dialed outside the tunnel");
    Split {
        setup,
        upload,
        transfer,
    }
}

async fn measure_carrier(
    name: &str,
    relay: &RelaySettings,
    echo: &[u8],
    bulk: &[u8],
    witness: Option<&aegis_server::phase_witness::ServerPhaseWitness>,
) -> Sample {
    let echo_time = split_transfer(relay, echo).await;
    report_carrier(name, "setup", 0, echo_time.setup);
    report_carrier(name, "echo", echo.len(), echo_time.transfer);
    report_client_marks(name);
    if let Some(witness) = witness {
        report_server(name, witness);
    }
    let bulk_time = split_transfer(relay, bulk).await;
    report_carrier(name, "setup_bulk", 0, bulk_time.setup);
    report_carrier(name, "upload", bulk.len(), bulk_time.upload);
    report_carrier(name, "bulk", bulk.len(), bulk_time.transfer);
    Sample {
        setup: echo_time.setup,
        echo: echo_time.transfer,
        bulk_setup: bulk_time.setup,
        bulk_bytes: bulk.len(),
        bulk: bulk_time.transfer,
    }
}

fn require_loopback_budget(name: &str, sample: &Sample) {
    assert!(
        sample.setup < Duration::from_millis(30),
        "{name} setup {:?}",
        sample.setup
    );
    assert!(
        sample.bulk_setup < Duration::from_millis(30),
        "{name} bulk setup {:?}",
        sample.bulk_setup
    );
    assert!(
        sample.echo < Duration::from_millis(20),
        "{name} echo {:?}",
        sample.echo
    );
    let per_sec = (sample.bulk_bytes as u128) * 1_000_000 / sample.bulk.as_micros().max(1);
    assert!(
        per_sec >= 50 * 1024 * 1024,
        "{name} bulk {per_sec} B/s in {:?}",
        sample.bulk
    );
}

#[tokio::test]
async fn relay_tcp_disables_nagle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        socket
    });
    let stream = super::connect_relay_tcp(&format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    assert!(stream.nodelay().unwrap());
    accepted.await.unwrap();
}

#[tokio::test]
async fn carrier_tcp_disables_nagle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
    let stream = super::connect_carrier_tcp(address).await.unwrap();
    assert!(stream.nodelay().unwrap());
    #[cfg(unix)]
    assert_chrome_keepalive(&stream);
    #[cfg(windows)]
    assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
    accepted.await.unwrap();
}

#[cfg(unix)]
fn assert_chrome_keepalive(stream: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let read = |level, name| {
        let mut value: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        value
    };
    assert_ne!(read(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let idle = libc::TCP_KEEPALIVE;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let idle = libc::TCP_KEEPIDLE;
    assert_eq!(read(libc::IPPROTO_TCP, idle), 45);
    // Chrome sets the probe interval on Linux and Android, not on Apple systems.
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    assert_eq!(read(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 45);
}

/// `source` without comment lines and `#[cfg(test)]` modules. The sources
/// are rustfmt-formatted, so an inline test module ends at the first line
/// that is its own indentation followed by `}`.
fn production_source(source: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let mut kept = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        if line.trim_start().starts_with("//") {
            index += 1;
            continue;
        }
        if line.trim() == "#[cfg(test)]" {
            let mut next = index + 1;
            while next < lines.len() && lines[next].trim_start().starts_with("#[") {
                next += 1;
            }
            let item = lines.get(next).copied().unwrap_or_default();
            let indent = &item[..item.len() - item.trim_start().len()];
            let declared = item
                .trim()
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ");
            if declared.starts_with("mod ") && declared.ends_with(';') {
                index = next + 1;
                continue;
            }
            if declared.starts_with("mod ") && declared.ends_with(" {") {
                let close = format!("{indent}}}");
                let end = lines[next + 1..]
                    .iter()
                    .position(|line| *line == close)
                    .expect("unclosed test module");
                index = next + 1 + end + 1;
                continue;
            }
        }
        kept.push(line);
        index += 1;
    }
    kept.join("\n")
}

/// A carrier dial outside `connect_carrier_tcp` keeps Nagle unless its author
/// remembers TCP_NODELAY. Every relay route, the relay probe and the WebRTC
/// broker and SFU signaling dials take that one helper. Web-response bootstrap
/// and ingress dial through `connect_prepared`, and a caller-owned socket is
/// prepared again in `handshake`.
#[test]
fn carrier_tcp_dials_disable_nagle() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.join("relay.rs"), root.join("webrtc.rs")];
    let mut directories = vec![root.join("relay"), root.join("webrtc")];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    assert!(files.len() > 10, "relay sources not found");
    let mut outside = Vec::new();
    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy();
        if name.ends_with("tests.rs") || name.ends_with("_fuzz.rs") {
            continue;
        }
        let text = production_source(&std::fs::read_to_string(path).unwrap());
        for pattern in ["TcpStream::connect", "TcpSocket::new"] {
            for (at, _) in text.match_indices(pattern) {
                let function = text[..at]
                    .rfind("fn ")
                    .and_then(|start| text[start + 3..].split(['(', '<']).next())
                    .unwrap_or_default();
                if !(path.ends_with("relay.rs") && function == "connect_carrier_tcp") {
                    outside.push(format!("{}: {pattern} in {function}", path.display()));
                }
            }
        }
    }
    assert!(outside.is_empty(), "dials without TCP_NODELAY: {outside:?}");
    let relay = production_source(&std::fs::read_to_string(root.join("relay.rs")).unwrap());
    let helper = &relay[relay.find("async fn connect_carrier_tcp").unwrap()..];
    let body = &helper[..helper.find("\n}").unwrap()];
    assert!(body.contains("stream.set_nodelay(true)?"));
    assert!(body.contains("aegis_core::set_chrome_tcp_keepalive(&stream)?"));

    let web_root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../aegis-web-carrier/src");
    let mut web_files = Vec::new();
    let mut web_directories = vec![web_root.clone()];
    while let Some(directory) = web_directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                web_directories.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                web_files.push(path);
            }
        }
    }
    assert!(web_files.len() > 3, "web-carrier sources not found");
    let mut web_outside = Vec::new();
    for path in &web_files {
        let name = path.file_name().unwrap().to_string_lossy();
        if name.ends_with("tests.rs") || name.ends_with("_fuzz.rs") {
            continue;
        }
        let text = production_source(&std::fs::read_to_string(path).unwrap());
        for pattern in ["TcpStream::connect", "TcpSocket::new"] {
            for (at, _) in text.match_indices(pattern) {
                let function = text[..at]
                    .rfind("fn ")
                    .and_then(|start| text[start + 3..].split(['(', '<']).next())
                    .unwrap_or_default()
                    .trim();
                if !(path.ends_with("client_connection.rs") && function == "connect_prepared") {
                    web_outside.push(format!("{}: {pattern} in {function}", path.display()));
                }
            }
        }
    }
    assert!(
        web_outside.is_empty(),
        "web-carrier dials without the shared socket preparation: {web_outside:?}"
    );
    let web_client =
        production_source(&std::fs::read_to_string(web_root.join("client_connection.rs")).unwrap());
    let prepared = &web_client[web_client.find("async fn connect_prepared").unwrap()..];
    let prepared_body = &prepared[..prepared.find("\n    }").unwrap()];
    assert!(prepared_body.contains("prepare_carrier_socket"));
    let prepare = &web_client[web_client.find("fn prepare_carrier_socket").unwrap()..];
    let prepare_body = &prepare[..prepare.find("\n    }").unwrap()];
    assert!(prepare_body.contains("stream.set_nodelay(true)?"));
    assert!(prepare_body.contains("aegis_core::set_chrome_tcp_keepalive"));
    let handshake = &web_client[web_client.find("async fn handshake").unwrap()..];
    let handshake_body = &handshake[..handshake.find("\n    }").unwrap()];
    assert!(
        handshake_body.contains("prepare_carrier_socket"),
        "caller-owned bootstrap and ingress sockets skip the shared preparation"
    );
}

fn bench_failover() -> CarrierFailoverSettings {
    CarrierFailoverSettings {
        base_cooldown_ms: 60_000,
        max_cooldown_ms: 60_000,
        degraded_threshold: 1,
        liveness_interval_ms: 0,
        liveness_timeout_ms: 3_000,
        collapse_rtt_ms: 500,
        max_networks: 4,
        persistent_network_salt: false,
    }
}

/// Web-response and enrolled QUIC are signed only behind a direct pin.
/// One reset puts that pin in cooldown, so the timed samples open on the
/// carrier under test and do not pay the reset again.
async fn prime_fallback(relay: &RelaySettings) {
    set_test_network(relay, NetworkKey::UNKNOWN);
    tcp_round_trip(relay, b"prime").await;
    assert_eq!(
        inspect(relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(1),
        "timed samples must open on the fallback carrier"
    );
}

struct EnrolledHoldGuard(String);

impl Drop for EnrolledHoldGuard {
    fn drop(&mut self) {
        aegis_server::session::clear_enrolled_inner_handshake_hold_for_tests(&self.0);
    }
}

struct ResponseHoldGuard(String);

impl Drop for ResponseHoldGuard {
    fn drop(&mut self) {
        aegis_server::session::clear_enrolled_quic_response_hold_for_tests(&self.0);
    }
}

fn enrolled_quic_config(fixture: &IdentityFixture) -> aegis_server::config::ServerConfig {
    let mut quic_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(fixture)).unwrap();
    quic_cfg.auth_token.clear();
    quic_cfg.limits.read_timeout_ms = 20_000;
    quic_cfg.limits.write_timeout_ms = 20_000;
    quic_cfg.transport.quic_required = true;
    quic_cfg.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    if let Some(inner) = quic_cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 20_000;
        inner.idle_timeout_ms = 30_000;
    }
    quic_cfg
}

/// Signed order is direct H2, then enrolled QUIC. QUIC cannot be the only
/// route and nothing is admitted after it.
fn h2_then_quic(relay: &mut RelaySettings, h2: SocketAddr, quic: SocketAddr) {
    relay.endpoints = vec![endpoint(h2), endpoint(quic)];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
}

/// UDP forwarder on a port the caller picks. `block` drops every datagram
/// both ways, the way a network that filters UDP 443 does; `packets`
/// counts what the client sent, dropped or not.
struct GatedUdp {
    address: SocketAddr,
    packets: Arc<AtomicUsize>,
    blocked: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for GatedUdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl GatedUdp {
    async fn bind(address: SocketAddr, upstream: SocketAddr) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        let address = socket.local_addr()?;
        let packets = Arc::new(AtomicUsize::new(0));
        let blocked = Arc::new(AtomicBool::new(false));
        let (seen, gate) = (packets.clone(), blocked.clone());
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            let mut client = None;
            loop {
                let (length, from) = match socket.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    // Windows: an earlier reply met a port the client closed.
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                if from != upstream {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                if gate.load(Ordering::SeqCst) {
                    continue;
                }
                if from == upstream {
                    if let Some(client) = client {
                        let _ = socket.send_to(&buffer[..length], client).await;
                    }
                } else {
                    client = Some(from);
                    let _ = socket.send_to(&buffer[..length], upstream).await;
                }
            }
        });
        Ok(Self {
            address,
            packets,
            blocked,
            task,
        })
    }

    fn packets(&self) -> usize {
        self.packets.load(Ordering::SeqCst)
    }

    fn block(&self, blocked: bool) {
        self.blocked.store(blocked, Ordering::SeqCst);
    }
}

/// One public socket in front of one server: the TCP proxy and the UDP
/// forwarder share `127.0.0.1:port`, as TCP 443 and UDP 443 of an own
/// server do.
async fn shared_front(server: SocketAddr) -> (FaultProxy, GatedUdp) {
    for _ in 0..32 {
        let tcp = FaultProxy::start(server).await;
        if let Ok(udp) = GatedUdp::bind(tcp.address(), server).await {
            return (tcp, udp);
        }
    }
    panic!("no port free for both TCP and UDP");
}

/// The own-server profile: enrolled QUIC first, direct H2 its fallback, both
/// at the same `IP:port`. QUIC carries while UDP passes; with UDP blocked the
/// same session moves to direct H2, and QUIC is preferred again after the
/// block lifts and the cooldown ends.
#[tokio::test]
async fn own_server_quic_leads_and_a_udp_block_falls_back_to_direct_h2_on_one_socket() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (server, _server) = start_server(enrolled_quic_config(&fixture)).await;
    let (tcp, udp) = shared_front(server).await;

    let mut relay = client(&fixture, Some(failover()));
    relay.server = tcp.address().to_string();
    relay.endpoints = vec![endpoint(tcp.address()), endpoint(tcp.address())];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    relay.validate_inner_tls_transport().unwrap();
    set_test_network(&relay, NetworkKey::UNKNOWN);

    tcp_round_trip(&relay, b"quic-first").await;
    udp_round_trip(&relay, b"quic-first-udp").await;
    assert!(udp.packets() > 0, "QUIC carried nothing");
    assert_eq!(tcp.accepted(), 0, "direct H2 dialed while QUIC works");
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(0)
    );

    udp.block(true);
    let sent_before = udp.packets();
    tcp_round_trip(&relay, b"udp-blocked").await;
    udp_round_trip(&relay, b"udp-blocked-udp").await;
    assert!(udp.packets() > sent_before, "QUIC was not tried first");
    assert!(tcp.forwarded() >= 1, "direct H2 did not carry the fallback");
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(1)
    );

    udp.block(false);
    tokio::time::sleep(Duration::from_millis(COOLDOWN_MS * 2 + 200)).await;
    let direct_before = tcp.forwarded();
    tcp_round_trip(&relay, b"quic-again").await;
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(0)
    );
    assert_eq!(tcp.forwarded(), direct_before, "QUIC trial fell back to H2");
}

async fn closed_tcp() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    address
}

/// Long enough that a direct pin opened by one failure stays last for the
/// following session, so enrolled QUIC is tried first and the direct pin is
/// still the next carrier.
fn parked_failover() -> CarrierFailoverSettings {
    CarrierFailoverSettings {
        base_cooldown_ms: 60_000,
        max_cooldown_ms: 60_000,
        degraded_threshold: 1,
        liveness_interval_ms: 250,
        liveness_timeout_ms: 3_000,
        collapse_rtt_ms: 500,
        max_networks: 4,
        persistent_network_salt: false,
    }
}

async fn tunnel_error(relay: &RelaySettings, payload: &[u8]) -> anyhow::Error {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut received = Vec::new();
            let _ = socket.read_to_end(&mut received).await;
            let _ = socket.write_all(&received).await;
        }
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None).await
    });
    app.write_all(payload).await.unwrap();
    let _ = app.shutdown().await;
    let error = tokio::time::timeout(Duration::from_secs(20), session)
        .await
        .expect("tunnel task")
        .expect("tunnel task panicked")
        .expect_err("the carrier must refuse this open");
    target.abort();
    error
}

struct DelayProxy(tokio::task::JoinHandle<()>);

impl Drop for DelayProxy {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Forwards each datagram after `delay`. Packet bytes are not rewritten.
async fn delay_udp(upstream: SocketAddr, delay: Duration) -> (SocketAddr, DelayProxy) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        let mut client = None;
        loop {
            let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let dest = if from == upstream {
                let Some(peer) = client else { continue };
                peer
            } else {
                client = Some(from);
                upstream
            };
            let packet = buffer[..length].to_vec();
            let writer = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = writer.send_to(&packet, dest).await;
            });
        }
    });
    (address, DelayProxy(task))
}

/// A hold before the H3 200 sends nothing. The direct pin is refused at once,
/// so the enrolled dial is the one that has to fail: on `connect_timeout_ms`,
/// not on Chrome's 10s crypto ceiling.
#[tokio::test]
async fn silent_enrolled_dial_fails_at_connect_timeout() {
    const HOLD_MS: u64 = 8_000;
    const CONNECT_MS: u64 = 1_500;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let refused = closed_tcp().await;
    let (quic_address, _quic) = start_server(enrolled_quic_config(&fixture)).await;
    aegis_server::session::hold_enrolled_quic_response_for_tests(&fixture.client_digest, HOLD_MS);
    let _hold = ResponseHoldGuard(fixture.client_digest.clone());

    let mut relay = client(&fixture, None);
    relay.connect_timeout_ms = CONNECT_MS;
    h2_then_quic(&mut relay, refused, quic_address);
    let started = Instant::now();
    let error = tunnel_error(&relay, b"silent-dial").await;
    let elapsed = started.elapsed();
    // The refused direct pin returns at once. Reaching the establishment
    // deadline means the pool switched to enrolled QUIC and stopped there
    // because the relay sent nothing. The terminal error is stringified, so
    // the typed switch signal is covered by the unit test.
    let text = format!("{error:#}");
    assert!(
        text.contains("deadline has elapsed"),
        "silence before the 200 should be the establishment deadline: {text}"
    );
    assert!(
        elapsed >= Duration::from_millis(CONNECT_MS - 400),
        "the dial failed before connect_timeout: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(HOLD_MS - 500),
        "the silent hold was waited out: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(6),
        "the dial used the 10s crypto ceiling: {elapsed:?}"
    );
}

/// Datagrams keep moving, slower than `connect_timeout_ms` per round trip.
/// The enrolled handshake has to finish: progress extends the deadline up to
/// Chrome's ceiling, and a fixed short timeout would cut it.
#[tokio::test]
async fn slow_enrolled_exchange_extends_past_connect_timeout() {
    const CONNECT_MS: u64 = 1_000;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (quic_address, _quic) = start_server(enrolled_quic_config(&fixture)).await;
    let (proxy, _delay) = delay_udp(quic_address, Duration::from_millis(350)).await;

    let mut relay = client(&fixture, None);
    relay.connect_timeout_ms = CONNECT_MS;
    // The direct pin is closed, so this session is the enrolled exchange.
    h2_then_quic(&mut relay, closed_tcp().await, proxy);
    let started = Instant::now();
    tcp_round_trip(&relay, b"slow-live").await;
    let elapsed = started.elapsed();
    assert!(
        elapsed > Duration::from_millis(CONNECT_MS),
        "the exchange never outran connect_timeout: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(12),
        "the exchange used more than the crypto and TLS ceilings: {elapsed:?}"
    );
}

/// After the H3 200 the relay sends nothing. The inner handshake must fail
/// inside `connect_timeout_ms` and the next carrier has to carry the session.
/// Enrolled QUIC is last in the signed program, so the direct pin is parked
/// in cooldown and this session tries QUIC first, with that pin still next.
#[tokio::test]
async fn silent_inner_handshake_yields_to_the_next_carrier() {
    const HOLD_MS: u64 = 8_000;
    const CONNECT_MS: u64 = 1_500;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut h2_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    h2_cfg.auth_token.clear();
    let (h2_address, _h2) = start_server(h2_cfg).await;
    let direct = FaultProxy::start(h2_address).await;
    direct.set(Fault::ResetAfterClientHello).await;
    let (quic_address, _quic) = start_server(enrolled_quic_config(&fixture)).await;

    let mut relay = client(&fixture, Some(parked_failover()));
    relay.connect_timeout_ms = CONNECT_MS;
    h2_then_quic(&mut relay, direct.address(), quic_address);
    set_test_network(&relay, NetworkKey::UNKNOWN);
    tcp_round_trip(&relay, b"land-on-quic").await;
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(1),
        "the landing session did not stay on enrolled QUIC"
    );
    direct.set(Fault::Pass).await;

    aegis_server::session::hold_enrolled_inner_handshake_for_tests(&fixture.client_digest, HOLD_MS);
    let _hold = EnrolledHoldGuard(fixture.client_digest.clone());
    let forwarded = direct.forwarded();
    let started = Instant::now();
    tcp_round_trip(&relay, b"silent-then-h2").await;
    let elapsed = started.elapsed();
    assert!(
        direct.forwarded() > forwarded,
        "the next carrier was not opened"
    );
    assert!(
        elapsed >= Duration::from_millis(CONNECT_MS - 400),
        "the silent inner handshake failed before connect_timeout: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(HOLD_MS - 500),
        "the silent inner hold was waited out: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(6),
        "the inner handshake used the 30s ceiling: {elapsed:?}"
    );
}

/// A certificate or device-identity refusal stops the pool. The next carrier
/// is enrolled QUIC and would accept a datagram; it must not see one. ECH
/// stays a stop as well: `require_accepted_ech` is still the outer TLS check,
/// and a refusal there is not a carrier signal (`inner_handshake_silence_switches_and_ech_text_does_not`).
#[tokio::test]
async fn certificate_and_identity_refusal_do_not_open_the_next_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut h2_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    h2_cfg.auth_token.clear();
    let (h2_address, _h2) = start_server(h2_cfg).await;
    let (quic_address, _quic) = start_server(enrolled_quic_config(&fixture)).await;
    let quic = UdpForward::start(quic_address).await;

    let foreign = IdentityFixture::new().unwrap();
    let mut wrong_ca = client(&fixture, None);
    wrong_ca.ca_cert = Some(foreign.outer_ca.clone());
    h2_then_quic(&mut wrong_ca, h2_address, quic.address);
    let certificate = tunnel_error(&wrong_ca, b"wrong-ca").await;
    assert!(
        !super::secure::retryable_pre_auth_failure(&certificate),
        "certificate refusal must stop: {certificate:#}"
    );
    assert_eq!(
        quic.packets(),
        0,
        "certificate refusal opened the next carrier"
    );

    let mut unlisted = client(&fixture, None);
    unlisted.inner_tls = Some(fixture.unlisted_client.clone());
    h2_then_quic(&mut unlisted, h2_address, quic.address);
    let identity = tunnel_error(&unlisted, b"unlisted").await;
    assert!(
        !super::secure::retryable_pre_auth_failure(&identity),
        "identity refusal must stop: {identity:#}"
    );
    assert_eq!(
        quic.packets(),
        0,
        "identity refusal opened the next carrier"
    );
}

/// Forwards each direction after `half`, coalescing bytes that arrive during
/// that wait into one flight. `half` of zero copies immediately. This is the
/// loopback stand's RTT: a 25 ms half is one 50 ms byte round trip. It does
/// not delay the kernel TCP handshake, which completes on the proxy accept.
struct ByteDelay {
    address: SocketAddr,
    connects: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ByteDelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ByteDelay {
    async fn start(upstream: SocketAddr, half: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let seen = connects.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                seen.fetch_add(1, Ordering::SeqCst);
                let Ok(server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                tokio::spawn(delay_copy(client_read, server_write, half));
                tokio::spawn(delay_copy(server_read, client_write, half));
            }
        });
        Self {
            address,
            connects,
            task,
        }
    }

    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }
}

async fn delay_copy(
    mut read: tokio::net::tcp::OwnedReadHalf,
    mut write: tokio::net::tcp::OwnedWriteHalf,
    half: Duration,
) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match read.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let mut n = n;
        if !half.is_zero() && n < buf.len() {
            let deadline = tokio::time::Instant::now() + half;
            while n < buf.len() {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                match tokio::time::timeout(left, read.read(&mut buf[n..])).await {
                    Ok(Ok(0)) | Ok(Err(_)) => {
                        let _ = write.write_all(&buf[..n]).await;
                        let _ = write.shutdown().await;
                        return;
                    }
                    Ok(Ok(more)) => n += more,
                    Err(_) => break,
                }
            }
        }
        if write.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = write.shutdown().await;
}

fn fmt_us(samples: &[Duration]) -> String {
    samples
        .iter()
        .map(|sample| sample.as_micros().to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn format_phases(marks: &[(&'static str, u128)]) -> String {
    let mut previous = 0u128;
    let mut parts = Vec::new();
    for (phase, us) in marks {
        parts.push(format!("{phase}:{}", us.saturating_sub(previous)));
        previous = *us;
    }
    parts.join(",")
}

fn phase_delta(marks: &[(&'static str, u128)], name: &str) -> Option<u128> {
    let mut previous = 0u128;
    for (phase, at) in marks {
        let delta = at.saturating_sub(previous);
        if *phase == name {
            return Some(delta);
        }
        previous = *at;
    }
    None
}

/// The cold flow's setup marks. Outer TLS, the HTTP 200, inner TLS and the
/// Open ack are each one byte round trip; HTTP/2 SETTINGS returns inside the
/// TLS flight and is not one of them. The application echo after `ready` is
/// the fifth. At a zero hold every one of those phases stays in milliseconds,
/// so the guest's ~1.5 s is these round trips and not a fixed timer.
fn assert_fresh_carrier_flights(marks: &[(&'static str, u128)], bare: Duration, half_ms: u64) {
    let delta = |name| phase_delta(marks, name).unwrap_or_else(|| panic!("missing phase {name}"));
    let tls = delta("tls");
    let h2 = delta("h2");
    let headers = delta("headers");
    let inner = delta("inner_tls");
    let open = delta("open_ack");
    assert!(
        h2 < 20_000,
        "http/2 settings took {h2} us, expected the tls flight"
    );
    let flights = [
        ("tls", tls),
        ("headers", headers),
        ("inner_tls", inner),
        ("open_ack", open),
    ];
    if half_ms == 0 {
        for (name, us) in flights {
            assert!(
                us < 50_000,
                "{name} took {us} us at RTT 0; a fixed wait does not belong in carrier setup"
            );
        }
        return;
    }
    let bare_us = bare.as_micros();
    let low = bare_us / 2;
    // A stalled worker may add a fraction of a second. A fixed 1.5 s wait
    // still sits above this band.
    let high = bare_us.saturating_add(1_000_000);
    for (name, us) in flights {
        assert!(
            (low..high).contains(&us),
            "{name} took {us} us, not one byte RTT (bare {bare_us} us)"
        );
    }
    let sum = tls + headers + inner + open;
    assert!(
        sum > bare_us.saturating_mul(3),
        "setup flights summed to {sum} us, bare {bare_us} us"
    );
}

/// One raw 32-byte echo through a fresh delay proxy. The timer starts after
/// `connect`, so the result is the byte RTT, not the TCP handshake. The echo
/// socket stays open until the client has read the reply: a FIN during the
/// return hold flushes early and reports only one direction.
async fn bare_echo_rtt(half: Duration) -> Duration {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut buf = [0u8; 32];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(&buf).await.unwrap();
        let mut tail = [0u8; 1];
        let _ = socket.read(&mut tail).await;
    });
    let proxy = ByteDelay::start(upstream, half).await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    client.set_nodelay(true).unwrap();
    let payload = [0x5Au8; 32];
    let started = Instant::now();
    client.write_all(&payload).await.unwrap();
    let mut got = [0u8; 32];
    client.read_exact(&mut got).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(got, payload);
    client.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), echo)
        .await
        .unwrap()
        .unwrap();
    elapsed
}

/// `rounds` echoes on one carried TCP flow. The first sample includes carrier
/// setup because the local accept returns before the relay path is open.
async fn tcp_exchanges(
    relay: &RelaySettings,
    rounds: usize,
) -> (Vec<Duration>, Vec<(&'static str, u128)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dial_mark = super::test_dial_mark();
    let target = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut buf = [0u8; 32];
        for _ in 0..rounds {
            socket.read_exact(&mut buf).await.unwrap();
            socket.write_all(&buf).await.unwrap();
        }
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        app.set_nodelay(true).unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    let settings = relay.clone();
    let epoch = super::secure::phase_marks::alloc_epoch();
    let session = tokio::spawn(async move {
        super::secure::reuse_outer_scope(super::secure::phase_marks::within(epoch, async move {
            super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None)
                .await
                .unwrap();
        }))
        .await;
    });
    let payload = [0x11u8; 32];
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let started = Instant::now();
        app.write_all(&payload).await.unwrap();
        let mut got = [0u8; 32];
        tokio::time::timeout(Duration::from_secs(20), app.read_exact(&mut got))
            .await
            .expect("tcp echo")
            .unwrap();
        assert_eq!(got, payload);
        samples.push(started.elapsed());
    }
    app.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), session)
        .await
        .expect("tcp flow")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), target)
        .await
        .expect("tcp target")
        .unwrap();
    let suffix = format!(":{port}");
    let dials = super::TEST_DIAL_LOG
        .lock()
        .unwrap()
        .get(dial_mark..)
        .map_or(0, |rest| {
            rest.iter().filter(|dial| dial.ends_with(&suffix)).count()
        });
    assert_eq!(dials, 0, "destination dialed outside the tunnel");
    (samples, super::secure::phase_marks::take(epoch))
}

/// `rounds` datagrams on one carried UDP flow. The first sample includes
/// carrier setup: the datagram waits in the flow channel until Open returns.
async fn udp_exchanges(relay: &RelaySettings, rounds: usize) -> Vec<Duration> {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let echo = tokio::spawn(async move {
        let mut buffer = vec![0u8; 2048];
        for _ in 0..rounds {
            let (length, from) = target.recv_from(&mut buffer).await.unwrap();
            target.send_to(&buffer[..length], from).await.unwrap();
        }
    });
    let (outbound, rx) = tokio::sync::mpsc::channel(4);
    let (tx, mut inbound) = tokio::sync::mpsc::channel(4);
    let settings = relay.clone();
    let flow = tokio::spawn(async move {
        super::secure::reuse_outer_scope(async move {
            super::run_relay_udp_flow(&settings, "127.0.0.1", port, rx, tx)
                .await
                .unwrap();
        })
        .await;
    });
    let payload = vec![0x22u8; 32];
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let started = Instant::now();
        outbound.send(payload.clone()).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(20), inbound.recv())
            .await
            .expect("udp echo")
            .expect("udp flow closed");
        assert_eq!(reply.payload, payload);
        samples.push(started.elapsed());
    }
    drop(outbound);
    tokio::time::timeout(Duration::from_secs(20), flow)
        .await
        .expect("udp flow")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), echo)
        .await
        .expect("udp target")
        .unwrap();
    samples
}

#[path = "carrier_loop_tests/first_exchange_tests.rs"]
mod first_exchange;

#[path = "carrier_loop_tests/handshake_slot_tests.rs"]
mod handshake_slot;

/// One carried TCP flow that stays open after its first echo, so it keeps
/// its HTTP/2 stream and the relay's stream slot.
struct HeldFlow {
    app: TcpStream,
    port: u16,
    session: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl HeldFlow {
    async fn open(relay: &RelaySettings) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        app.set_nodelay(true).unwrap();
        let (local, _) = pair.accept().await.unwrap();
        let settings = relay.clone();
        let session = tokio::spawn(async move {
            let target = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let mut buf = [0u8; 32];
                loop {
                    if socket.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    if socket.write_all(&buf).await.is_err() {
                        break;
                    }
                }
            });
            let result = super::secure::reuse_outer_scope(async move {
                super::run_relay_tunnel(
                    local,
                    &settings,
                    "127.0.0.1".into(),
                    port,
                    None,
                    None,
                    None,
                )
                .await
            })
            .await;
            target.abort();
            result
        });
        Self { app, port, session }
    }

    async fn exchange(&mut self) -> Duration {
        let payload = [0x11u8; 32];
        let started = Instant::now();
        self.app.write_all(&payload).await.unwrap();
        let mut got = [0u8; 32];
        tokio::time::timeout(Duration::from_secs(20), self.app.read_exact(&mut got))
            .await
            .expect("held echo")
            .unwrap();
        assert_eq!(got, payload);
        started.elapsed()
    }

    async fn close(mut self) {
        self.app.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(20), self.session)
            .await
            .expect("held flow")
            .unwrap()
            .unwrap();
    }
}

/// The relay allows two streams. Three live flows must all complete, the
/// third inside the reused-flow budget, and the second endpoint must see
/// no TCP. Queueing on the full connection would hold the third until a
/// slot freed or the dial timed out.
#[tokio::test]
async fn third_stream_on_a_full_connection_stays_on_the_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    cfg.auth_token.clear();
    cfg.transport.h2_max_concurrent_streams = 2;
    cfg.limits.read_timeout_ms = 20_000;
    cfg.limits.write_timeout_ms = 20_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 20_000;
        inner.idle_timeout_ms = 20_000;
    }
    let (address, _server) = start_server(cfg).await;
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_address = trap.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_seen = trap_hits.clone();
    let trap_task = tokio::spawn(async move {
        while let Ok((socket, _)) = trap.accept().await {
            trap_seen.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    for half_ms in [0u64, 25] {
        let half = Duration::from_millis(half_ms);
        let bare = bare_echo_rtt(half).await;
        let proxy = ByteDelay::start(address, half).await;
        let mut relay = client(&fixture, Some(failover()));
        relay.server = proxy.address.to_string();
        relay.connect_timeout_ms = 15_000;
        relay.endpoints = vec![endpoint(proxy.address), endpoint(trap_address)];
        set_test_network(&relay, NetworkKey::UNKNOWN);
        let before = proxy.connects();
        let trap_before = trap_hits.load(Ordering::SeqCst);
        let dial_mark = super::test_dial_mark();
        let mut first = HeldFlow::open(&relay).await;
        let first_exchange = first.exchange().await;
        let mut second = HeldFlow::open(&relay).await;
        let second_exchange = second.exchange().await;
        let mut third = HeldFlow::open(&relay).await;
        let third_exchange = third.exchange().await;
        let still = first.exchange().await;
        let connects = proxy.connects() - before;
        let trapped = trap_hits.load(Ordering::SeqCst) - trap_before;
        println!(
            "stream_cap half_ms={half_ms} bare_us={} connects={connects} trapped={trapped} first_us={} second_us={} third_us={} still_us={}",
            bare.as_micros(),
            first_exchange.as_micros(),
            second_exchange.as_micros(),
            third_exchange.as_micros(),
            still.as_micros(),
        );
        assert_eq!(trapped, 0, "third stream left the carrier");
        assert_eq!(
            connects, 2,
            "a full connection must dial one more outer connection, saw {connects}"
        );
        let ceiling = bare.saturating_mul(3) + Duration::from_millis(200);
        assert!(
            still < ceiling,
            "held stream's next exchange {still:?} exceeded {ceiling:?}"
        );
        if half_ms == 25 {
            let budget = bare.saturating_mul(3) + Duration::from_millis(40);
            assert!(
                third_exchange < budget,
                "third stream {third_exchange:?} exceeded {budget:?} (bare {bare:?})"
            );
        } else {
            assert!(
                third_exchange < Duration::from_millis(50),
                "third stream {third_exchange:?} at RTT 0"
            );
        }
        for port in [first.port, second.port, third.port] {
            let suffix = format!(":{port}");
            let dials = super::TEST_DIAL_LOG
                .lock()
                .unwrap()
                .get(dial_mark..)
                .map_or(0, |rest| {
                    rest.iter().filter(|dial| dial.ends_with(&suffix)).count()
                });
            assert_eq!(dials, 0, "destination dialed outside the tunnel");
        }
        first.close().await;
        second.close().await;
        third.close().await;
    }
    trap_task.abort();
}

/// Counts client→server payload bytes per accepted connection. When `cut` is
/// set, the next client→server read is discarded and that socket is reset, so
/// a POST already queued by the client never becomes response headers.
struct ObservedLink {
    address: SocketAddr,
    connects: Arc<AtomicUsize>,
    up: Arc<std::sync::Mutex<Vec<Arc<AtomicUsize>>>>,
    cut: Arc<AtomicBool>,
    cuts: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ObservedLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ObservedLink {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let up = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cut = Arc::new(AtomicBool::new(false));
        let cuts = Arc::new(AtomicUsize::new(0));
        let seen = connects.clone();
        let up_slots = up.clone();
        let cut_flag = cut.clone();
        let cut_count = cuts.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                seen.fetch_add(1, Ordering::SeqCst);
                let Ok(server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let bytes = Arc::new(AtomicUsize::new(0));
                up_slots.lock().unwrap().push(bytes.clone());
                let cut_flag = cut_flag.clone();
                let cut_count = cut_count.clone();
                let reset = socket2::SockRef::from(&client).try_clone().unwrap();
                tokio::spawn(async move {
                    let (mut client_read, mut client_write) = client.into_split();
                    let (mut server_read, mut server_write) = server.into_split();
                    let mut client_buf = vec![0u8; 64 * 1024];
                    let mut server_buf = vec![0u8; 64 * 1024];
                    loop {
                        tokio::select! {
                            read = client_read.read(&mut client_buf) => {
                                let n = match read {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => n,
                                };
                                if cut_flag.swap(false, Ordering::SeqCst) {
                                    cut_count.fetch_add(1, Ordering::SeqCst);
                                    let _ = reset.set_linger(Some(Duration::ZERO));
                                    break;
                                }
                                bytes.fetch_add(n, Ordering::SeqCst);
                                if server_write.write_all(&client_buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            read = server_read.read(&mut server_buf) => {
                                let n = match read {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => n,
                                };
                                if client_write.write_all(&server_buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self {
            address,
            connects,
            up,
            cut,
            cuts,
            task,
        }
    }

    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    fn up(&self, index: usize) -> usize {
        self.up.lock().unwrap()[index].load(Ordering::SeqCst)
    }
}

fn direct_server(fixture: &IdentityFixture) -> aegis_server::config::ServerConfig {
    let mut cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(fixture)).unwrap();
    cfg.auth_token.clear();
    cfg.limits.read_timeout_ms = 60_000;
    cfg.limits.write_timeout_ms = 60_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 20_000;
        inner.idle_timeout_ms = 20_000;
    }
    cfg
}

/// The server closes the reused connection as the next POST is written, before
/// any response headers. That one refusal stays on this carrier: a fresh
/// connection, and the other endpoint sees no TCP.
#[tokio::test]
async fn reused_post_reset_before_headers_redials_the_same_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_address = trap.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_seen = trap_hits.clone();
    let trap_task = tokio::spawn(async move {
        while let Ok((socket, _)) = trap.accept().await {
            trap_seen.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, Some(failover()));
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    relay.endpoints = vec![endpoint(proxy.address), endpoint(trap_address)];
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let mut first = HeldFlow::open(&relay).await;
    first.exchange().await;
    first.close().await;
    proxy.cut.store(true, Ordering::SeqCst);
    let mut second = HeldFlow::open(&relay).await;
    second.exchange().await;
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "refusal left the carrier"
    );
    assert_eq!(
        proxy.cuts.load(Ordering::SeqCst),
        1,
        "the reused POST was not cut"
    );
    assert_eq!(
        proxy.connects(),
        2,
        "the refusal must open one fresh connection, saw {}",
        proxy.connects()
    );
    second.close().await;
    trap_task.abort();
}

/// A connection with no open stream is not reused after half the server's
/// default read timeout. Closing it writes no further client bytes.
#[tokio::test]
async fn idle_outer_connection_is_replaced_without_a_frame() {
    assert_eq!(
        super::secure::IDLE_REUSE.as_millis(),
        u128::from(aegis_server::config::ServerLimits::default().read_timeout_ms / 2)
    );
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_address = trap.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_seen = trap_hits.clone();
    let trap_task = tokio::spawn(async move {
        while let Ok((socket, _)) = trap.accept().await {
            trap_seen.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, Some(failover()));
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    relay.endpoints = vec![endpoint(proxy.address), endpoint(trap_address)];
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let mut first = HeldFlow::open(&relay).await;
    first.exchange().await;
    first.close().await;
    let quiet = proxy.up(0);
    tokio::time::sleep(super::secure::IDLE_REUSE + Duration::from_secs(1)).await;
    assert_eq!(proxy.up(0), quiet, "idle connection sent bytes");
    let mut second = HeldFlow::open(&relay).await;
    second.exchange().await;
    assert_eq!(
        proxy.up(0),
        quiet,
        "replacing the idle connection wrote a frame"
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "idle close left the carrier"
    );
    assert_eq!(
        proxy.connects(),
        2,
        "the next flow must dial, saw {}",
        proxy.connects()
    );
    second.close().await;
    trap_task.abort();
}

#[test]
fn signed_carrier_idle_replaces_the_fixed_reuse_window() {
    let mut settings = RelaySettings::default();
    assert_eq!(
        super::secure::reuse_window(&settings),
        super::secure::IDLE_REUSE
    );
    settings.carrier_idle_ms = Some(120_000);
    assert_eq!(
        super::secure::reuse_window(&settings),
        Duration::from_millis(120_000)
    );
    settings.carrier_idle_ms = Some(14_999);
    assert_eq!(
        super::secure::reuse_window(&settings),
        super::secure::IDLE_REUSE
    );
}

/// The relay hold is the client window plus 30 s. A local setting past
/// 120 s would outlive that hold, so the reuse window must refuse it.
#[test]
fn reuse_window_rejects_a_client_idle_past_the_relay_margin() {
    let mut settings = RelaySettings {
        carrier_idle_ms: Some(120_000),
        ..Default::default()
    };
    assert_eq!(
        super::secure::reuse_window(&settings),
        Duration::from_millis(120_000)
    );
    for idle in [120_001u64, 300_000] {
        settings.carrier_idle_ms = Some(idle);
        assert_eq!(
            super::secure::reuse_window(&settings),
            super::secure::IDLE_REUSE,
            "{idle} ms leaves no 30 s margin under the relay hold"
        );
    }
}

/// Failover liveness on one pooled connection must not send a PING per
/// session. Four open sessions stay near the byte count of one.
#[tokio::test]
async fn liveness_pings_do_not_scale_with_sessions() {
    let (one, connects_one) = idle_liveness_bytes(1).await;
    let (four, connects_four) = idle_liveness_bytes(4).await;
    println!(
        "liveness idle upstream bytes in 3 s: one={one} (connects {connects_one}) four={four} (connects {connects_four})"
    );
    assert!(
        four <= one.saturating_mul(2).saturating_add(64),
        "four sessions sent {four} B in 3 s against {one} B for one session (connects {connects_one}/{connects_four})"
    );
}

async fn idle_liveness_bytes(sessions: usize) -> (usize, usize) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_address = trap.local_addr().unwrap();
    let trap_task = tokio::spawn(async move {
        while let Ok((socket, _)) = trap.accept().await {
            drop(socket);
        }
    });
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, Some(failover()));
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    relay.endpoints = vec![endpoint(proxy.address), endpoint(trap_address)];
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let mut flows = Vec::new();
    for _ in 0..sessions {
        let mut flow = HeldFlow::open(&relay).await;
        flow.exchange().await;
        flows.push(flow);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let total = |link: &ObservedLink| {
        (0..link.connects())
            .map(|index| link.up(index))
            .sum::<usize>()
    };
    let before = total(&proxy);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = total(&proxy);
    let connects = proxy.connects();
    for flow in flows {
        flow.close().await;
    }
    trap_task.abort();
    (after - before, connects)
}

/// After one authenticated stream the direct relay must still be there past
/// its unauthenticated read timeout. The client window (15 s) is longer than
/// this pause, so a second TCP means the relay closed.
#[tokio::test]
async fn authenticated_carrier_outlives_the_read_timeout() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg = direct_server(&fixture);
    cfg.limits.read_timeout_ms = 3_000;
    cfg.limits.post_auth_idle_ms = Some(aegis_core::config_types::POST_AUTH_IDLE_MS);
    let (address, _server) = start_server(cfg).await;
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, None);
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    let mut first = HeldFlow::open(&relay).await;
    first.exchange().await;
    first.close().await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let mut second = HeldFlow::open(&relay).await;
    second.exchange().await;
    assert_eq!(
        proxy.connects(),
        1,
        "the relay closed the authenticated carrier, saw {}",
        proxy.connects()
    );
    second.close().await;
}

/// An explicit 120 s idle keeps the same outer connection across a 16 s pause.
#[tokio::test]
async fn signed_idle_reuses_the_outer_connection_past_fifteen_seconds() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, None);
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    relay.carrier_idle_ms = Some(120_000);
    let mut first = HeldFlow::open(&relay).await;
    first.exchange().await;
    first.close().await;
    tokio::time::sleep(Duration::from_secs(16)).await;
    let mut second = HeldFlow::open(&relay).await;
    second.exchange().await;
    assert_eq!(
        proxy.connects(),
        1,
        "the client retired the carrier at 15 s, saw {}",
        proxy.connects()
    );
    second.close().await;
}

/// The RTT probe times the pooled traffic connection. It does not dial.
#[tokio::test]
async fn rtt_probe_pings_the_pooled_connection() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, None);
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    let mut flow = HeldFlow::open(&relay).await;
    flow.exchange().await;
    let (tx, rx) = std::sync::mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let settings = relay.clone();
    let probe = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let stop_from_sample = flag.clone();
        runtime.block_on(super::secure::watch_outer_ping(
            &settings,
            &flag,
            move |elapsed| {
                let _ = tx.send(elapsed);
                stop_from_sample.store(true, Ordering::Release);
            },
            |_| {},
        ));
    });
    // This test runtime is current-thread and also drives the carrier. A
    // blocking wait would leave the PING unwritten.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sample = None;
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(elapsed) => {
                sample = Some(elapsed);
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    stop.store(true, Ordering::Release);
    probe.join().expect("probe thread");
    assert!(sample.is_some(), "probe produced no sample");
    assert_eq!(
        proxy.connects(),
        1,
        "the probe dialed its own connection, saw {}",
        proxy.connects()
    );
    flow.close().await;
}

async fn review_idle_after_close_order(reverse: bool) -> usize {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, None);
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    let mut first = HeldFlow::open(&relay).await;
    first.exchange().await;
    let mut second = HeldFlow::open(&relay).await;
    second.exchange().await;
    assert_eq!(proxy.connects(), 1, "second flow did not share the carrier");
    if reverse {
        second.close().await;
        first.close().await;
    } else {
        first.close().await;
        second.close().await;
    }
    tokio::time::sleep(super::secure::IDLE_REUSE + Duration::from_secs(1)).await;
    let mut third = HeldFlow::open(&relay).await;
    third.exchange().await;
    let seen = proxy.connects();
    third.close().await;
    seen
}

/// Unsigned profile, two overlapping streams closed in open order: the
/// carrier idle past 15 s must not be reused (control).
#[tokio::test]
async fn review_in_order_close_retires_after_the_window() {
    let seen = review_idle_after_close_order(false).await;
    assert_eq!(seen, 2, "in-order close: idle carrier reused, saw {seen}");
}

/// Same, but the later stream ends first. The 15 s window must still apply.
#[tokio::test]
async fn review_reverse_close_retires_after_the_window() {
    let seen = review_idle_after_close_order(true).await;
    assert_eq!(
        seen, 2,
        "reverse close: idle carrier reused past the window, saw {seen}"
    );
}

/// The Android RTT probe with a carrier failover policy (pool of two or
/// more endpoints). The traffic session's liveness watcher owns the pooled
/// connection's PING handle.
#[tokio::test]
async fn review_rtt_probe_samples_with_a_failover_policy() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_address = trap.local_addr().unwrap();
    let trap_task = tokio::spawn(async move {
        while let Ok((socket, _)) = trap.accept().await {
            drop(socket);
        }
    });
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, Some(failover()));
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    relay.endpoints = vec![endpoint(proxy.address), endpoint(trap_address)];
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let mut flow = HeldFlow::open(&relay).await;
    flow.exchange().await;
    let sample = probe_sample(&relay, Duration::from_secs(12)).await;
    let connects = proxy.connects();
    flow.close().await;
    trap_task.abort();
    assert!(
        sample.is_some(),
        "failover policy: probe produced no sample in 12 s (connects {connects})"
    );
}

async fn probe_sample(settings: &RelaySettings, wait: Duration) -> Option<Duration> {
    let (tx, rx) = std::sync::mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let settings = settings.clone();
    let probe = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let stop_from_sample = flag.clone();
        runtime.block_on(super::secure::watch_outer_ping(
            &settings,
            &flag,
            move |elapsed| {
                let _ = tx.send(elapsed);
                stop_from_sample.store(true, Ordering::Release);
            },
            |_| {},
        ));
    });
    let deadline = Instant::now() + wait;
    let mut sample = None;
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(elapsed) => {
                sample = Some(elapsed);
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    stop.store(true, Ordering::Release);
    probe.join().expect("probe thread");
    sample
}

fn shaping_marker() -> aegis_core::carrier_runtime::PrivacySettings {
    aegis_core::carrier_runtime::PrivacySettings {
        payload_bytes: 64,
        cadence_ms: 20,
        buffer_bytes: 4096,
        max_wire_bytes: 1_048_576,
        io_timeout_ms: 1_000,
        session_timeout_ms: 30_000,
        max_queue_delay_ms: 1_000,
        poisson_pacing: None,
        net_shaper: None,
        adaptive_channel: None,
        arrival_envelope: None,
        cover_stream: None,
        bit_traps: None,
        liu_channel: None,
    }
}

/// A pooled connection with no open stream must not receive a periodic PING.
#[tokio::test]
async fn rtt_probe_does_not_ping_an_idle_pooled_connection() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, None);
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    let mut flow = HeldFlow::open(&relay).await;
    flow.exchange().await;
    flow.close().await;
    let quiet = proxy.up(0);
    let sample = probe_sample(&relay, Duration::from_secs(2)).await;
    assert!(
        sample.is_none(),
        "idle pooled connection produced an RTT sample"
    );
    assert_eq!(proxy.up(0), quiet, "idle pooled connection sent a PING");
    assert_eq!(proxy.connects(), 1, "the probe dialed");
}

/// Shaping owns the wire schedule. The probe sends nothing and reports nothing.
#[tokio::test]
async fn rtt_probe_stays_quiet_when_the_profile_shapes() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, None);
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    let mut flow = HeldFlow::open(&relay).await;
    flow.exchange().await;
    let quiet = proxy.up(0);
    let mut shaped = relay.clone();
    shaped.authenticated_shaping = Some(shaping_marker());
    let sample = probe_sample(&shaped, Duration::from_secs(2)).await;
    assert!(sample.is_none(), "shaped profile produced an RTT sample");
    assert_eq!(proxy.up(0), quiet, "shaped profile sent a PING");
    flow.close().await;
}

#[test]
fn a_bridge_ignores_the_signed_carrier_idle() {
    let settings = RelaySettings {
        carrier_idle_ms: Some(120_000),
        https_bridge: Some(aegis_core::https_bridge::ClientSettings {
            authority: "bridge.test".into(),
            path: "/relay".into(),
            enrollment_path: "/enroll".into(),
            credential_file: std::path::PathBuf::from("/var/lib/aegis/bridge.key"),
        }),
        ..Default::default()
    };
    assert_eq!(
        super::secure::reuse_window(&settings),
        super::secure::IDLE_REUSE
    );
}

#[test]
fn a_fronted_route_ignores_the_signed_carrier_idle() {
    let settings = RelaySettings {
        carrier_idle_ms: Some(120_000),
        carrier_program: Some(aegis_core::carrier_program::CarrierProgramSettings {
            routes: vec![aegis_core::carrier_program::CarrierRoute {
                channel: aegis_core::carrier_program::CarrierChannel::FrontedH2,
                endpoint_index: 0,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        }),
        ..Default::default()
    };
    assert_eq!(
        super::secure::reuse_window(&settings),
        super::secure::IDLE_REUSE
    );
}

#[test]
fn a_direct_route_keeps_the_signed_carrier_idle() {
    let settings = RelaySettings {
        carrier_idle_ms: Some(120_000),
        carrier_program: Some(aegis_core::carrier_program::CarrierProgramSettings {
            routes: vec![aegis_core::carrier_program::CarrierRoute {
                channel: aegis_core::carrier_program::CarrierChannel::DirectH2,
                endpoint_index: 0,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        }),
        ..Default::default()
    };
    assert_eq!(
        super::secure::reuse_window(&settings),
        std::time::Duration::from_millis(120_000)
    );
}

#[test]
fn a_mixed_program_ignores_the_signed_carrier_idle() {
    let settings = RelaySettings {
        carrier_idle_ms: Some(120_000),
        carrier_program: Some(aegis_core::carrier_program::CarrierProgramSettings {
            routes: vec![
                aegis_core::carrier_program::CarrierRoute {
                    channel: aegis_core::carrier_program::CarrierChannel::DirectH2,
                    endpoint_index: 0,
                },
                aegis_core::carrier_program::CarrierRoute {
                    channel: aegis_core::carrier_program::CarrierChannel::FrontedH2,
                    endpoint_index: 1,
                },
            ],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        }),
        ..Default::default()
    };
    assert_eq!(
        super::secure::reuse_window(&settings),
        super::secure::IDLE_REUSE
    );
}

/// One carried echo per task, all started together on a warm carrier.
/// Returns how many did not complete.
async fn burst_failures(relay: &RelaySettings, flows: usize) -> usize {
    let mut tasks = Vec::with_capacity(flows);
    for _ in 0..flows {
        let relay = relay.clone();
        tasks.push(tokio::spawn(async move {
            tcp_exchanges(&relay, 1).await;
        }));
    }
    let mut failed = 0;
    for task in tasks {
        if task.await.is_err() {
            failed += 1;
        }
    }
    failed
}

/// The relay admits sixteen concurrent device handshakes per client address
/// and refuses the rest. A page opens about twenty connections at once, and
/// on a 250-400 ms mobile path every one of them is still in its handshake
/// when the last starts. The client must queue past the relay's budget, not
/// lose flows. The control run against a larger budget shows the refusals
/// are that budget and nothing else.
#[tokio::test]
async fn burst_of_new_flows_stays_inside_the_relay_handshake_budget() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let burst = 24;
    for per_peer in [64usize, 16] {
        let mut cfg = direct_server(&fixture);
        let inner = cfg.transport.inner_tls.as_mut().unwrap();
        if per_peer == 16 {
            assert_eq!(
                inner.admission.max_handshakes_per_peer, 16,
                "the relay default changed; recheck the client queue"
            );
        }
        inner.admission.max_handshakes_per_peer = per_peer;
        let (address, _server) = start_server(cfg).await;
        let proxy = ByteDelay::start(address, Duration::from_millis(40)).await;
        let mut relay = client(&fixture, None);
        relay.server = proxy.address.to_string();
        relay.connect_timeout_ms = 15_000;
        // Warm the outer connection: the burst is inner handshakes only.
        tcp_exchanges(&relay, 1).await;
        let failed = burst_failures(&relay, burst).await;
        println!("handshake_burst per_peer={per_peer} flows={burst} failed={failed}");
        assert_eq!(
            failed, 0,
            "{failed} of {burst} new flows were lost at a per-peer budget of {per_peer}"
        );
    }
}

/// A device-identity refusal on a reused POST already has response headers.
/// It must not open a second connection and must not try the next carrier.
#[tokio::test]
async fn reused_identity_refusal_does_not_redial_or_leave_the_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_address = trap.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_seen = trap_hits.clone();
    let trap_task = tokio::spawn(async move {
        while let Ok((socket, _)) = trap.accept().await {
            trap_seen.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    let proxy = ObservedLink::start(address).await;
    let mut relay = client(&fixture, Some(failover()));
    relay.server = proxy.address.to_string();
    relay.connect_timeout_ms = 15_000;
    relay.endpoints = vec![endpoint(proxy.address), endpoint(trap_address)];
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let mut first = HeldFlow::open(&relay).await;
    first.exchange().await;
    first.close().await;
    assert_eq!(proxy.connects(), 1, "the warm connection was not kept");
    relay.inner_tls = Some(fixture.unlisted_client.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut received = Vec::new();
            let _ = socket.read_to_end(&mut received).await;
        }
    });
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        super::secure::reuse_outer_scope(async move {
            super::run_relay_tunnel(local, &settings, "127.0.0.1".into(), port, None, None, None)
                .await
        })
        .await
    });
    app.write_all(b"unlisted").await.unwrap();
    let _ = app.shutdown().await;
    let error = tokio::time::timeout(Duration::from_secs(20), session)
        .await
        .expect("tunnel task")
        .expect("tunnel task panicked")
        .expect_err("unlisted identity must be refused");
    target.abort();
    assert!(
        !super::secure::retryable_pre_auth_failure(&error),
        "identity refusal must stop: {error:#}"
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "identity refusal left the carrier"
    );
    assert_eq!(
        proxy.connects(),
        1,
        "identity refusal redialed, saw {}",
        proxy.connects()
    );
    trap_task.abort();
}

include!("carrier_loop_stand_tests.rs");

#[path = "privacy_stand_tests.rs"]
mod privacy_stand;

#[path = "quic_handshake_trust_tests.rs"]
mod quic_handshake_trust;

#[path = "device_refusal_trust_tests.rs"]
mod device_refusal_trust;

#[path = "quic_unnamed_close_tests.rs"]
mod quic_unnamed_close;

#[path = "carrier_batch_tests.rs"]
mod carrier_batch;

#[path = "quic_events_tests.rs"]
mod quic_events;

#[path = "target_refusal_tests.rs"]
mod target_refusal;

#[path = "carrier_loop_tests/associate_closed_port_tests.rs"]
mod associate_closed_port;

mod quic_v2;
