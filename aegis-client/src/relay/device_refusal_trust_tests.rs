//! Who may tell this device that it is refused.
//!
//! Until the server is verified, anyone on the path can write a TLS alert: it
//! is seven clear bytes. Such an alert is a cut carrier, and the next one is
//! tried. The verified server still stops a device it does not know.

use super::super::device_authorization::refusal;
use super::*;
use aegis_client::device_certificate_status::DeviceRefusal;
use aegis_core::carrier_program::SECURE_WS_PATH;

const BACKENDS: [RelayTlsBackend; 2] = [
    RelayTlsBackend::Rustls,
    RelayTlsBackend::ChromeLikeExperimental,
];

const ATTEMPTS: usize = 10;

/// Every alert a client may take for a certificate or device refusal.
const ALERTS: [u8; 8] = [42, 43, 44, 45, 46, 48, 49, 116];

/// Answers each ClientHello with one clear fatal alert. It has no TLS key.
struct AlertForger {
    address: SocketAddr,
    forged: Arc<AtomicUsize>,
    _task: Owned,
}

impl AlertForger {
    async fn start(alert: u8) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let forged = Arc::new(AtomicUsize::new(0));
        let seen = forged.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut hello = [0; 4096];
                if matches!(socket.read(&mut hello).await, Ok(1..))
                    && socket.write_all(&[21, 3, 3, 0, 2, 2, alert]).await.is_ok()
                {
                    seen.fetch_add(1, Ordering::SeqCst);
                    // Read the rest, so that no reset overtakes the alert.
                    while matches!(socket.read(&mut hello).await, Ok(1..)) {}
                }
            }
        });
        Self {
            address,
            forged,
            _task: Owned(task),
        }
    }
}

/// Direct H2 first, then `channel`.
fn h2_then(relay: &mut RelaySettings, h2: SocketAddr, channel: CarrierChannel, next: SocketAddr) {
    h2_then_quic(relay, h2, next);
    relay.server = h2.to_string();
    relay.carrier_program.as_mut().unwrap().routes[1].channel = channel;
    relay.validate_inner_tls_transport().unwrap();
    set_test_network(relay, NetworkKey::UNKNOWN);
}

fn websocket_server(fixture: &IdentityFixture) -> aegis_server::config::ServerConfig {
    let mut config = direct_server(fixture);
    config.transport.secure_websocket_path = Some(SECURE_WS_PATH.into());
    config
}

#[tokio::test]
async fn a_forged_outer_alert_is_never_a_device_refusal() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut believed = Vec::new();
    for backend in BACKENDS {
        for channel in [CarrierChannel::DirectH2, CarrierChannel::HttpsWs] {
            for alert in ALERTS {
                let fixture = IdentityFixture::new().unwrap();
                let forger = AlertForger::start(alert).await;
                let mut relay = client(&fixture, Some(failover()));
                relay.tls_backend = backend;
                let (h2, next) = match channel {
                    CarrierChannel::DirectH2 => (forger.address, closed_tcp().await),
                    _ => (closed_tcp().await, forger.address),
                };
                h2_then(&mut relay, h2, CarrierChannel::HttpsWs, next);
                let error = tunnel_error(&relay, b"forged").await;
                assert!(
                    forger.forged.load(Ordering::SeqCst) > 0,
                    "{backend:?} {channel:?}: the alert was not sent: {error:#}"
                );
                if let Some(reason) = refusal(&error) {
                    believed.push(format!("{backend:?} {channel:?} alert {alert}: {reason:?}"));
                }
            }
        }
    }
    assert!(believed.is_empty(), "{}", believed.join("\n"));
}

#[tokio::test]
async fn a_forged_outer_alert_moves_the_session_to_the_next_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        let fixture = IdentityFixture::new().unwrap();
        let (honest, _server) = start_server(websocket_server(&fixture)).await;
        let forger = AlertForger::start(49).await;
        let mut relay = client(&fixture, Some(failover()));
        relay.tls_backend = backend;
        h2_then(&mut relay, forger.address, CarrierChannel::HttpsWs, honest);
        let reply = super::quic_handshake_trust::session(&relay, b"after-forged-alert").await;
        assert!(forger.forged.load(Ordering::SeqCst) > 0, "{backend:?}");
        assert_eq!(
            reply.as_deref(),
            Ok(b"after-forged-alert".as_slice()),
            "{backend:?}"
        );
        assert_eq!(
            inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
            Some(1),
            "{backend:?}: the cut carrier is still the active one"
        );
    }
}

#[tokio::test]
async fn the_verified_server_tells_an_unknown_device_why_on_every_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        for channel in [
            CarrierChannel::DirectH2,
            CarrierChannel::HttpsWs,
            CarrierChannel::MasqueQuic,
        ] {
            let fixture = IdentityFixture::new().unwrap();
            let (server, _server) = start_server(match channel {
                CarrierChannel::MasqueQuic => enrolled_quic_config(&fixture),
                _ => websocket_server(&fixture),
            })
            .await;
            let mut relay = client(&fixture, Some(failover()));
            relay.tls_backend = backend;
            relay.inner_tls = Some(fixture.unlisted_client.clone());
            match channel {
                CarrierChannel::DirectH2 => {
                    let closed = closed_tcp().await;
                    h2_then(&mut relay, server, CarrierChannel::HttpsWs, closed);
                }
                _ => h2_then(&mut relay, closed_tcp().await, channel, server),
            }
            // The question every client asks before it carries traffic, then
            // what its flows see. Over H2 and WebSocket the relay lets its
            // alert about the certificate leave before it ends the stream;
            // before, it reset the stream first and the alert was lost, so
            // Windows (H2 only) showed a silent server instead of the refusal.
            // Enrolled QUIC answers a 403 marked as a device refusal; before,
            // it sent the prober page and the device learnt nothing.
            let expected = aegis_client::online_expectation::OnlineExpectation {
                certificate_sha256: "00".repeat(32),
                not_after_unix_secs: u64::MAX,
                issued_generation: None,
                snapshot_sha256: None,
            };
            let mut slowest = Duration::ZERO;
            let (mut asked, mut flows) = (0, 0);
            for _ in 0..ATTEMPTS {
                let started = Instant::now();
                let answer = super::super::policy_ack(&relay, &expected).await;
                slowest = slowest.max(started.elapsed());
                let error = answer.expect_err("an unlisted device is confirmed");
                assert!(
                    !super::super::secure::retryable_pre_auth_failure(&error),
                    "{backend:?} {channel:?}: {error:#}"
                );
                asked += usize::from(refusal(&error) == Some(DeviceRefusal::Rejected));
                let error = tunnel_error(&relay, b"unlisted").await;
                flows += usize::from(refusal(&error) == Some(DeviceRefusal::Rejected));
            }
            eprintln!(
                "device-refusal: {backend:?} {channel:?}: question {asked}/{ATTEMPTS}, \
                 flow {flows}/{ATTEMPTS}, slowest question {slowest:?}"
            );
            assert_eq!(
                (asked, flows),
                (ATTEMPTS, ATTEMPTS),
                "{backend:?} {channel:?}: the relay's refusal is not what the device saw"
            );
            assert!(
                slowest < Duration::from_secs(2),
                "{backend:?} {channel:?}: {slowest:?}"
            );
        }
    }
}
