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
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            let mut client = None;
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                if from == upstream {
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

async fn start_server(config: aegis_server::config::ServerConfig) -> (SocketAddr, Owned) {
    config.validate_auth_tokens().unwrap();
    let (ready, address) = tokio::sync::oneshot::channel();
    let task = Owned(tokio::spawn(async move {
        let _ = aegis_server::run_server_with_bound_ready_and_shutdown(
            config,
            ready,
            std::future::pending(),
        )
        .await;
    }));
    let address = tokio::time::timeout(Duration::from_secs(5), address)
        .await
        .expect("server ready")
        .expect("server bound");
    (address, task)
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
    let mut directories = vec![root.join("relay")];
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
                if !(path.ends_with("client.rs") && function == "connect_prepared") {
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
        production_source(&std::fs::read_to_string(web_root.join("client.rs")).unwrap());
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
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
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

/// Wide/full-tun's per-flow entry (`run_relay_tunnel` / `run_relay_udp_flow`)
/// on loopback. RTT 0 is a direct socket. RTT 50 ms is a 25 ms hold on each
/// byte flight; the kernel handshake to the delay proxy is not held. Each
/// sample is the time from the first offered payload byte to the first
/// response byte. The same flow's second exchange has no setup.
#[tokio::test]
async fn new_flow_first_exchange_on_delayed_loopback() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    cfg.auth_token.clear();
    cfg.limits.read_timeout_ms = 20_000;
    cfg.limits.write_timeout_ms = 20_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 20_000;
        inner.idle_timeout_ms = 20_000;
    }
    let (address, _server) = start_server(cfg).await;
    for half_ms in [0u64, 25] {
        let half = Duration::from_millis(half_ms);
        let bare = bare_echo_rtt(half).await;
        let proxy = ByteDelay::start(address, half).await;
        let mut relay = client(&fixture, None);
        relay.server = proxy.address.to_string();
        relay.connect_timeout_ms = 15_000;
        let before = proxy.connects();
        super::secure::phase_marks::clear();
        let (tcp_first, marks) = tcp_exchanges(&relay, 2).await;
        let phases = format_phases(&marks);
        assert_fresh_carrier_flights(&marks, bare, half_ms);
        let (tcp_next, _) = tcp_exchanges(&relay, 2).await;
        let udp_first = udp_exchanges(&relay, 2).await;
        let udp_next = udp_exchanges(&relay, 2).await;
        let connects = proxy.connects() - before;
        println!(
            "flow_stand half_ms={half_ms} bare_us={} connects={connects} tcp_first_us={} tcp_next_us={} udp_first_us={} udp_next_us={} phases_us={phases}",
            bare.as_micros(),
            fmt_us(&tcp_first),
            fmt_us(&tcp_next),
            fmt_us(&udp_first),
            fmt_us(&udp_next),
        );
        let ceiling = bare.saturating_mul(3) + Duration::from_millis(200);
        for (name, samples) in [
            ("tcp_first", &tcp_first),
            ("tcp_next", &tcp_next),
            ("udp_first", &udp_first),
            ("udp_next", &udp_next),
        ] {
            assert_eq!(samples.len(), 2, "{name}");
            assert!(
                samples[1] < ceiling,
                "{name} second exchange {:?} exceeded {ceiling:?} (bare {bare:?})",
                samples[1]
            );
            assert!(
                samples[0] < Duration::from_secs(15),
                "{name} first exchange {:?}",
                samples[0]
            );
        }
        assert_eq!(
            connects, 1,
            "later flows reuse the established carrier, saw {connects}"
        );
        if half_ms == 25 {
            let budget = bare.saturating_mul(3) + Duration::from_millis(40);
            for (name, samples) in [
                ("tcp_next", &tcp_next),
                ("udp_first", &udp_first),
                ("udp_next", &udp_next),
            ] {
                assert!(
                    samples[0] < budget,
                    "{name} first exchange {:?} exceeded {budget:?} (bare {bare:?})",
                    samples[0]
                );
            }
        }
    }
}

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

/// Loopback setup and transfer for each carrier the client already opens.
/// Setup ends at `ready` (no application bytes). Echo is 32 bytes after
/// that. Bulk is 16 MiB on the next connection, also after its own setup.
#[tokio::test]
#[ignore = "loopback carrier throughput bench"]
async fn loopback_carrier_bench() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let ping = vec![0x11u8; 32];
    let bulk = vec![0x5Au8; BULK_BYTES];
    // `AEGIS_CARRIER_BENCH=quic` measures only the enrolled path. The loss
    // stand uses it so a run is one QUIC establishment and one 16 MiB echo.
    let quic_only = std::env::var("AEGIS_CARRIER_BENCH").as_deref() == Ok("quic");
    if quic_only && std::env::var_os("AEGIS_LOSS_ROLE").is_some() {
        loss_veth_enrolled().await;
        return;
    }
    let mut direct_sample = None;
    let mut bridge_sample = None;

    if !quic_only {
        let mut direct_cfg: aegis_server::config::ServerConfig =
            toml::from_str(&direct_config(&fixture)).unwrap();
        direct_cfg.auth_token.clear();
        let (direct_address, _direct, direct_witness) = start_watched(direct_cfg).await;
        let mut relay = client(&fixture, None);
        relay.endpoints = vec![endpoint(direct_address)];
        relay.carrier_program = Some(CarrierProgramSettings {
            routes: vec![CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        direct_sample =
            Some(measure_carrier("direct-h2", &relay, &ping, &bulk, Some(&direct_witness)).await);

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
        let (bridge_address, _bridge, bridge_witness) = start_watched(bridge_cfg).await;
        let mut relay = client(&fixture, None);
        relay.https_bridge = Some(policy.clone());
        relay.endpoints = vec![endpoint(bridge_address)];
        relay.carrier_program = Some(CarrierProgramSettings {
            routes: vec![CarrierRoute {
                channel: CarrierChannel::OwnHttpsBridge,
                endpoint_index: 0,
            }],
            bridge: Some(BridgeDeclaration {
                authority: policy.authority,
                path: policy.path,
                enrollment_path: policy.enrollment_path,
            }),
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        bridge_sample =
            Some(measure_carrier("own-bridge", &relay, &ping, &bulk, Some(&bridge_witness)).await);

        // The loss stand cannot meet the loopback budget, and web-response plus
        // enrolled QUIC are a different path. `AEGIS_CARRIER_BENCH=h2` stops after
        // the two TCP carriers so five runs stay about the H2 comparison.
        if std::env::var("AEGIS_CARRIER_BENCH").as_deref() == Ok("h2") {
            return;
        }
    }

    if !quic_only {
        let parked = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = FaultProxy::start(parked.local_addr().unwrap()).await;
        direct.set(Fault::ResetAfterClientHello).await;
        let mut harness = Harness::new(&fixture, 8_000).await.unwrap();
        let web = WebResponseSettings {
            authority: "site.test".into(),
            descriptor_path: "/private/descriptor".into(),
            allowed_ingress_ips: vec!["127.0.0.1".parse().unwrap()],
            credential_file: fixture.admission_file.clone(),
        };
        let mut relay = client(&fixture, Some(bench_failover()));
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
        prime_fallback(&relay).await;
        measure_carrier("web-response", &relay, &ping, &bulk, None).await;
        harness.finish().await.unwrap();
    }

    let mut quic_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    quic_cfg.auth_token.clear();
    quic_cfg.transport.quic_required = true;
    quic_cfg.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    // The inner handshake can run to Chrome's 30s ceiling while the relay
    // keeps sending or acknowledging. The fixture's 3s server timer, and the
    // 5s admission deadline measured from QUIC accept, would still abort that
    // handshake under loss.
    quic_cfg.limits.read_timeout_ms = 30_000;
    quic_cfg.limits.write_timeout_ms = 30_000;
    if let Some(inner) = quic_cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 30_000;
        inner.idle_timeout_ms = 60_000;
    }
    let (quic_address, _quic) = start_server(quic_cfg).await;
    let parked = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct = FaultProxy::start(parked.local_addr().unwrap()).await;
    direct.set(Fault::ResetAfterClientHello).await;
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
    measure_carrier("enrolled-quic", &relay, &ping, &bulk, None).await;
    if let (Some(direct_sample), Some(bridge_sample)) = (&direct_sample, &bridge_sample) {
        require_loopback_budget("direct-h2", direct_sample);
        require_loopback_budget("own-bridge", bridge_sample);
    }
}

fn report_baseline(name: &str, elapsed: Duration) {
    let bytes_per_sec = (BULK_BYTES as u128) * 1_000_000 / elapsed.as_micros().max(1);
    println!(
        "carrier={name} kind=bulk bytes={BULK_BYTES} elapsed_us={} bytes_per_sec={bytes_per_sec}",
        elapsed.as_micros(),
    );
}

async fn bare_tcp_echo(payload: &[u8]) {
    let cc = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .unwrap_or_else(|_| "unavailable".into());
    println!("carrier=bare-tcp congestion_control={}", cc.trim());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let expected = payload.len();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut received = vec![0u8; expected];
        socket.read_exact(&mut received).await.unwrap();
        socket.write_all(&received).await.unwrap();
    });
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.set_nodelay(true).unwrap();
    let started = Instant::now();
    socket.write_all(payload).await.unwrap();
    let mut received = vec![0u8; payload.len()];
    socket.read_exact(&mut received).await.unwrap();
    report_baseline("bare-tcp", started.elapsed());
    assert_eq!(received, payload);
    server.await.unwrap();
}

async fn bare_quinn_echo(payload: &[u8]) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"bare".to_vec()];
    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    // The enrolled server keeps Quinn's default congestion controller and
    // receive windows. Only the client installs the Chrome flow-control limits.
    server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server_endpoint.local_addr().unwrap();
    let expected = payload.len();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let mut received = vec![0u8; expected];
        recv.read_exact(&mut received).await.unwrap();
        send.write_all(&received).await.unwrap();
        send.finish().unwrap();
        // Dropping the endpoint before the peer ACKs the FIN aborts the echo.
        let _ = send.stopped().await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"bare".to_vec()];
    let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    let transport =
        super::masque::masque_transport_config(&RelaySettings::default(), None).unwrap();
    client_config.transport_config(transport);
    let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_endpoint.set_default_client_config(client_config);
    println!(
        "carrier=bare-quinn client_transport=masque_transport_config server_transport=quinn-default"
    );
    let connection = client_endpoint
        .connect(address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let started = Instant::now();
    send.write_all(payload).await.unwrap();
    send.finish().unwrap();
    let mut received = vec![0u8; payload.len()];
    recv.read_exact(&mut received).await.unwrap();
    report_baseline("bare-quinn", started.elapsed());
    assert_eq!(received, payload);
    server.await.unwrap();
    client_endpoint.close(quinn::VarInt::from_u32(0), b"baseline done");
}

/// Host TCP and a Quinn connection with the same transport config the enrolled
/// carrier uses. The loss stand runs this beside the enrolled bulk sample.
#[tokio::test]
#[ignore = "loss-stand baseline: bare TCP and bare quinn"]
async fn loss_stand_baselines() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if std::env::var_os("AEGIS_LOSS_ROLE").is_some() {
        loss_veth_baselines().await;
        return;
    }
    let payload = vec![0x5Au8; BULK_BYTES];
    bare_tcp_echo(&payload).await;
    bare_quinn_echo(&payload).await;
}

const LOSS_SERVER_IP: &str = "10.0.0.1";
const LOSS_CLIENT_IP: &str = "10.0.0.2";

fn loss_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("AEGIS_LOSS_DIR").expect("AEGIS_LOSS_DIR"))
}

fn loss_runs() -> usize {
    std::env::var("AEGIS_LOSS_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|runs| *runs > 0)
        .unwrap_or(1)
}

fn loss_write(name: &str, bytes: &[u8]) {
    let path = loss_dir().join(name);
    std::fs::write(&path, bytes).unwrap();
}

fn loss_wait_file(name: &str) -> Vec<u8> {
    let path = loss_dir().join(name);
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Ok(bytes) = std::fs::read(&path) {
            if !bytes.is_empty() {
                return bytes;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("loss stand did not publish {name}");
}

const LOSS_CLIENT_DONE: &str = "client-done";
/// The client read budget is 180s and the session join is 30s. The wait
/// starts after echo shutdown, so it only covers the unread tail.
const LOSS_CLIENT_DONE_WAIT: Duration = Duration::from_secs(210);

async fn loss_wait_client_done() {
    let path = loss_dir().join(LOSS_CLIENT_DONE);
    let deadline = Instant::now() + LOSS_CLIENT_DONE_WAIT;
    loop {
        if let Ok(bytes) = tokio::fs::read(&path).await {
            if !bytes.is_empty() {
                return;
            }
        }
        if Instant::now() >= deadline {
            panic!("loss stand did not publish {LOSS_CLIENT_DONE}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Bare TCP and bare Quinn across the stand's veth. The server namespace
/// binds 10.0.0.1. The client namespace binds 10.0.0.2. One process cannot
/// be in both namespaces, so the stand runs this test twice.
async fn loss_veth_baselines() {
    match std::env::var("AEGIS_LOSS_ROLE").unwrap().as_str() {
        "server" => loss_baseline_server().await,
        "client" => loss_baseline_client().await,
        other => panic!("AEGIS_LOSS_ROLE must be server or client, got {other}"),
    }
}

async fn loss_baseline_server() {
    let tcp = TcpListener::bind(format!("{LOSS_SERVER_IP}:0"))
        .await
        .unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    loss_write("quinn.der", cert.der().as_ref());
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"bare".to_vec()];
    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let quinn = quinn::Endpoint::server(
        server_config,
        format!("{LOSS_SERVER_IP}:0").parse().unwrap(),
    )
    .unwrap();
    let quinn_port = quinn.local_addr().unwrap().port();
    loss_write(
        "baseline",
        format!("tcp {tcp_port}\nquinn {quinn_port}\n").as_bytes(),
    );
    let runs = loss_runs();
    let tcp_task = tokio::spawn(async move {
        for _ in 0..runs {
            let (mut socket, _) = tcp.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut received = vec![0u8; BULK_BYTES];
            socket.read_exact(&mut received).await.unwrap();
            socket.write_all(&received).await.unwrap();
        }
    });
    let quinn_task = tokio::spawn(async move {
        for _ in 0..runs {
            let incoming = quinn.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let mut received = vec![0u8; BULK_BYTES];
            recv.read_exact(&mut received).await.unwrap();
            send.write_all(&received).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        }
    });
    tcp_task.await.unwrap();
    quinn_task.await.unwrap();
}

async fn loss_baseline_client() {
    let text = String::from_utf8(loss_wait_file("baseline")).unwrap();
    let mut tcp_port = None;
    let mut quinn_port = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("tcp"), Some(port)) => tcp_port = port.parse().ok(),
            (Some("quinn"), Some(port)) => quinn_port = port.parse().ok(),
            _ => {}
        }
    }
    let tcp_port: u16 = tcp_port.expect("tcp port");
    let quinn_port: u16 = quinn_port.expect("quinn port");
    let payload = vec![0x5Au8; BULK_BYTES];
    let cc = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .unwrap_or_else(|_| "unavailable".into());
    println!("carrier=bare-tcp congestion_control={}", cc.trim());
    for _ in 0..loss_runs() {
        let local: SocketAddr = format!("{LOSS_CLIENT_IP}:0").parse().unwrap();
        let remote: SocketAddr = format!("{LOSS_SERVER_IP}:{tcp_port}").parse().unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(local).unwrap();
        let mut stream = socket.connect(remote).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let started = Instant::now();
        stream.write_all(&payload).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        report_baseline("bare-tcp", started.elapsed());
        assert_eq!(received, payload);
    }
    let cert = rustls::pki_types::CertificateDer::from(loss_wait_file("quinn.der"));
    for _ in 0..loss_runs() {
        loss_quinn_client(&payload, quinn_port, &cert).await;
    }
}

async fn loss_quinn_client(
    payload: &[u8],
    port: u16,
    cert: &rustls::pki_types::CertificateDer<'static>,
) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"bare".to_vec()];
    let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    let transport =
        super::masque::masque_transport_config(&RelaySettings::default(), None).unwrap();
    client_config.transport_config(transport);
    let local: SocketAddr = format!("{LOSS_CLIENT_IP}:0").parse().unwrap();
    let mut endpoint = quinn::Endpoint::client(local).unwrap();
    endpoint.set_default_client_config(client_config);
    let remote: SocketAddr = format!("{LOSS_SERVER_IP}:{port}").parse().unwrap();
    let connection = endpoint
        .connect(remote, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let started = Instant::now();
    send.write_all(payload).await.unwrap();
    send.finish().unwrap();
    let mut received = vec![0u8; payload.len()];
    recv.read_exact(&mut received).await.unwrap();
    report_baseline("bare-quinn", started.elapsed());
    assert_eq!(received, payload);
    endpoint.close(quinn::VarInt::from_u32(0), b"baseline done");
}

async fn loss_veth_enrolled() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    match std::env::var("AEGIS_LOSS_ROLE").unwrap().as_str() {
        "server" => loss_enrolled_server().await,
        "client" => loss_enrolled_client().await,
        other => panic!("AEGIS_LOSS_ROLE must be server or client, got {other}"),
    }
}

/// Echo `rounds` times: read until the client half-closes, write those bytes
/// back, shut the write side. `release` completes when the client has read
/// the reply. Returning at shutdown drops the enrolled server before that read.
async fn echo_rounds_until_released(
    echo: TcpListener,
    rounds: usize,
    release: impl std::future::Future<Output = ()> + Send,
) {
    for _ in 0..rounds {
        let (mut socket, _) = echo.accept().await.expect("loss echo accept");
        socket.set_nodelay(true).expect("loss echo nodelay");
        let mut received = Vec::new();
        socket
            .read_to_end(&mut received)
            .await
            .expect("loss echo read");
        socket.write_all(&received).await.expect("loss echo write");
        socket.shutdown().await.expect("loss echo shutdown");
    }
    release.await;
}

/// The loss stand must still be holding the enrolled server after the echo
/// target shuts its write side. The client has not read the reply yet.
#[tokio::test]
async fn loss_stand_echo_shutdown_does_not_release_the_enrolled_server() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(echo_rounds_until_released(echo, 1, async move {
        let _ = release_rx.await;
    }));
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(b"echo-body").await.unwrap();
    client.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !served.is_finished(),
        "echo shutdown released the enrolled server before the client read"
    );
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"echo-body");
    let _ = release_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), served)
        .await
        .expect("echo rounds did not finish after the client read")
        .unwrap();
}

async fn loss_enrolled_server() {
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg = enrolled_quic_config(&fixture);
    cfg.listen = format!("{LOSS_SERVER_IP}:0");
    cfg.limits.read_timeout_ms = 60_000;
    cfg.limits.write_timeout_ms = 60_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 30_000;
        inner.idle_timeout_ms = 60_000;
    }
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let _ = std::fs::remove_file(loss_dir().join(LOSS_CLIENT_DONE));
    let (address, server) = start_server(cfg).await;
    loss_write(
        "enrolled",
        format!(
            "quic {}\necho {}\nouter_ca {}\nclient_ca {}\nclient_cert {}\nclient_key {}\n",
            address,
            echo_port,
            fixture.outer_ca.display(),
            fixture.client.server_ca.display(),
            fixture.client.cert.display(),
            fixture.client.key.display(),
        )
        .as_bytes(),
    );
    // Two accepts per run: the 32-byte echo, then the 16 MiB bulk.
    // Echo shutdown only means the target wrote the reply into the relay.
    // The enrolled server stays up until the client has read that reply.
    echo_rounds_until_released(echo, loss_runs() * 2, loss_wait_client_done()).await;
    drop(server);
    drop(fixture);
}

async fn loss_enrolled_client() {
    let text = String::from_utf8(loss_wait_file("enrolled")).unwrap();
    let mut fields = std::collections::HashMap::<String, String>::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(' ') {
            fields.insert(key.to_owned(), value.to_owned());
        }
    }
    let quic: SocketAddr = fields["quic"].parse().unwrap();
    let echo_port: u16 = fields["echo"].parse().unwrap();
    let mut relay = RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "site.test".into(),
        auth_token: String::new(),
        ca_cert: Some(std::path::PathBuf::from(&fields["outer_ca"])),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
        tls_backend: RelayTlsBackend::Rustls,
        connect_timeout_ms: 5_000,
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            server_name: "inner.test".into(),
            server_ca: std::path::PathBuf::from(&fields["client_ca"]),
            cert: std::path::PathBuf::from(&fields["client_cert"]),
            key: std::path::PathBuf::from(&fields["client_key"]),
        }),
        ..RelaySettings::default()
    };
    let refused = closed_tcp().await;
    h2_then_quic(&mut relay, refused, quic);
    let ping = vec![0x11u8; 32];
    let bulk = vec![0x5Au8; BULK_BYTES];
    for _ in 0..loss_runs() {
        loss_measure(&relay, &ping, echo_port).await;
        let sample = loss_measure(&relay, &bulk, echo_port).await;
        report_carrier("enrolled-quic", "bulk", bulk.len(), sample);
    }
    loss_write(LOSS_CLIENT_DONE, b"read");
}

async fn loss_measure(relay: &RelaySettings, payload: &[u8], echo_port: u16) -> Duration {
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
    let opened = Instant::now();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(
            local,
            &settings,
            "127.0.0.1".into(),
            echo_port,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    });
    loop {
        if super::secure::phase_marks::marks()
            .iter()
            .any(|(phase, _)| *phase == "ready")
        {
            break;
        }
        if opened.elapsed() > Duration::from_secs(30) {
            panic!(
                "loss-stand setup did not finish: {:?}",
                super::secure::phase_marks::marks()
            );
        }
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    let setup = opened.elapsed();
    report_carrier("enrolled-quic", "setup", 0, setup);
    let started = Instant::now();
    app.write_all(payload).await.unwrap();
    app.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(180), app.read_to_end(&mut received))
        .await
        .expect("loss-stand echo")
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(received, payload);
    tokio::time::timeout(Duration::from_secs(30), session)
        .await
        .expect("loss-stand session")
        .unwrap();
    elapsed
}

#[path = "privacy_stand_tests.rs"]
mod privacy_stand;

#[path = "quic_handshake_trust_tests.rs"]
mod quic_handshake_trust;

#[path = "carrier_batch_tests.rs"]
mod carrier_batch;

#[path = "quic_events_tests.rs"]
mod quic_events;

#[path = "target_refusal_tests.rs"]
mod target_refusal;
