//! A relay that closes enrolled QUIC before its 200 and names no reason says
//! nothing about the device. It does so for a banned address, for a first
//! request that came late and while it shuts down. A good device records no
//! refusal then, and the same settings connect once the cause is gone.

use super::super::device_authorization::refusal;
use super::*;

const BACKENDS: [RelayTlsBackend; 2] = [
    RelayTlsBackend::Rustls,
    RelayTlsBackend::ChromeLikeExperimental,
];

/// Enrolled QUIC is the carrier that answers: the direct pin is closed.
async fn quic_client(
    fixture: &IdentityFixture,
    backend: RelayTlsBackend,
    quic: SocketAddr,
) -> RelaySettings {
    let mut relay = client(fixture, Some(failover()));
    relay.tls_backend = backend;
    relay.connect_timeout_ms = 10_000;
    h2_then_quic(&mut relay, closed_tcp().await, quic);
    set_test_network(&relay, NetworkKey::UNKNOWN);
    relay
}

/// The relay's close ended the attempt, and it is not a refusal.
async fn closed_without_a_verdict(relay: &RelaySettings, cause: &str) {
    let error = tunnel_error(relay, b"closed").await;
    let text = format!("{error:#}");
    assert!(
        text.contains("named no reason"),
        "{cause}: not the relay's close: {text}"
    );
    assert_eq!(refusal(&error), None, "{cause}: {text}");
}

async fn connects(relay: &RelaySettings, cause: &str) {
    assert_eq!(
        super::quic_handshake_trust::session(relay, b"back")
            .await
            .as_deref(),
        Ok(b"back".as_slice()),
        "{cause}"
    );
}

/// One enrolled request that also carries a bearer token. No client sends
/// that, and the relay counts it as a failed login.
async fn failed_login(relay: &RelaySettings, quic: SocketAddr) {
    let authority = super::super::transport_authority_for_host("site.test", "server_name").unwrap();
    // The relay judges the request, not the fingerprint: plain rustls will do.
    let mut plain = relay.clone();
    plain.tls_backend = RelayTlsBackend::Rustls;
    let config =
        super::super::masque_crypto::enrolled_h3_client_config(&plain, &authority).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let connection = endpoint.connect(quic, "site.test").unwrap().await.unwrap();
    let (_owner, mut requests) = h3::client::builder()
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{SECURE_QUIC_AUTHORITY}"))
        .header(http::header::AUTHORIZATION, "Bearer guess")
        .body(())
        .unwrap();
    // A banned address loses the connection before or during the request.
    if let Ok(mut stream) = requests.send_request(request).await {
        if let Ok(answer) = stream.recv_response().await {
            assert_ne!(answer.status(), http::StatusCode::OK);
        }
    }
    tokio::time::timeout(Duration::from_secs(5), connection.closed())
        .await
        .expect("the relay ends a failed login");
}

/// A revoked or unknown device keeps asking. It is stopped each time, and the
/// good devices behind its address still connect.
#[tokio::test]
async fn a_device_the_relay_does_not_know_does_not_ban_its_address() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        let fixture = IdentityFixture::new().unwrap();
        let mut config = enrolled_quic_config(&fixture);
        config.rate_limit.enabled = true;
        config.rate_limit.max_auth_failures_per_ip = 3;
        config.rate_limit.ban_duration_secs = 300;
        let (quic, _server) = start_server(config).await;
        let mut unknown = quic_client(&fixture, backend, quic).await;
        unknown.inner_tls = Some(fixture.unlisted_client.clone());
        for _ in 0..10 {
            tunnel_error(&unknown, b"unknown").await;
        }
        let relay = quic_client(&fixture, backend, quic).await;
        connects(&relay, "after ten attempts of an unknown device").await;

        // What does count still bans on the third failure.
        for failure in 1..=3 {
            failed_login(&relay, quic).await;
            if failure == 2 {
                connects(&relay, "two failures are below the limit").await;
            }
        }
        closed_without_a_verdict(&relay, "the third failure").await;
    }
}

#[tokio::test]
async fn a_ban_earned_by_a_neighbour_is_not_a_refusal_of_this_device() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        let fixture = IdentityFixture::new().unwrap();
        let mut config = enrolled_quic_config(&fixture);
        config.rate_limit.enabled = true;
        config.rate_limit.max_auth_failures_per_ip = 1;
        config.rate_limit.ban_duration_secs = 3;
        let (quic, _server) = start_server(config).await;
        let relay = quic_client(&fixture, backend, quic).await;
        failed_login(&relay, quic).await;
        closed_without_a_verdict(&relay, "ban").await;
        tokio::time::sleep(Duration::from_millis(3_500)).await;
        connects(&relay, "the ban ended").await;
    }
}

#[tokio::test]
async fn a_relay_that_stops_during_the_login_does_not_refuse_the_device() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        let fixture = IdentityFixture::new().unwrap();
        let mut config = enrolled_quic_config(&fixture);
        config.limits.shutdown_grace_ms = 1_000;
        let (ready, bound) = tokio::sync::oneshot::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let mut server = Owned(tokio::spawn(async move {
            let _ = aegis_server::run_server_with_bound_ready_and_shutdown(config, ready, async {
                let _ = stopped.await;
            })
            .await;
        }));
        let quic = bound.await.unwrap();
        // The login waits for its 200 while the relay goes down.
        aegis_server::session::hold_enrolled_quic_response_for_tests(&fixture.client_digest, 8_000);
        let _hold = ResponseHoldGuard(fixture.client_digest.clone());
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let _ = stop.send(());
        });
        let relay = quic_client(&fixture, backend, quic).await;
        closed_without_a_verdict(&relay, "shutdown").await;
        stopper.await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), &mut server.0)
            .await
            .expect("the relay stops")
            .unwrap();

        aegis_server::session::clear_enrolled_quic_response_hold_for_tests(&fixture.client_digest);
        let mut config = enrolled_quic_config(&fixture);
        config.listen = quic.to_string();
        let (again, _server) = start_server(config).await;
        assert_eq!(again, quic);
        connects(&relay, "the relay is back").await;
    }
}

/// Passes the QUIC handshake and holds the client's 1-RTT packets, the first
/// request among them, while `late` is set.
struct LateRequest {
    address: SocketAddr,
    late: Arc<std::sync::atomic::AtomicBool>,
    _task: Owned,
}

impl LateRequest {
    async fn start(upstream: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let late = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let holding = late.clone();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            let mut client = None;
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let packet = &buffer[..length];
                if from == upstream {
                    if let Some(client) = client {
                        let _ = socket.send_to(packet, client).await;
                    }
                    continue;
                }
                client = Some(from);
                let short_header = packet.first().is_some_and(|first| first & 0x80 == 0);
                if !(short_header && holding.load(Ordering::SeqCst)) {
                    let _ = socket.send_to(packet, upstream).await;
                }
            }
        });
        Self {
            address,
            late,
            _task: Owned(task),
        }
    }
}

#[tokio::test]
async fn a_late_first_request_is_not_a_refusal_of_the_device() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        let fixture = IdentityFixture::new().unwrap();
        let mut config = enrolled_quic_config(&fixture);
        config.limits.read_timeout_ms = 1_500;
        let (server, _server) = start_server(config).await;
        let link = LateRequest::start(server).await;
        let relay = quic_client(&fixture, backend, link.address).await;
        closed_without_a_verdict(&relay, "late request").await;
        link.late.store(false, Ordering::SeqCst);
        connects(&relay, "the request is in time").await;
    }
}
