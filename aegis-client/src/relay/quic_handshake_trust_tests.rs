//! What may end a session before the QUIC peer is authenticated.
//!
//! A CONNECTION_CLOSE that arrives before the handshake completes is network
//! input: anyone who sees the client Initial can forge one, with any code. It
//! is a carrier failure and the next carrier is tried. A server certificate
//! this client verified and refused, and a device identity the authenticated
//! server refused, stop the session without another carrier. Every session
//! here runs with the product's outer connection reuse.

use super::*;

#[path = "../forged_quic_close.rs"]
mod forged_close;

use forged_close::{close, unproven_frames, Forger, HANDSHAKE_FAILURE};

const BACKENDS: [RelayTlsBackend; 2] = [
    RelayTlsBackend::Rustls,
    RelayTlsBackend::ChromeLikeExperimental,
];

/// Enrolled QUIC first, direct H2 next.
pub(super) fn quic_then_h2(relay: &mut RelaySettings, quic: SocketAddr, h2: SocketAddr) {
    relay.server = h2.to_string();
    h2_then_quic(relay, h2, quic);
    if let Some(program) = relay.carrier_program.as_mut() {
        program.routes.reverse();
    }
    relay.validate_inner_tls_transport().unwrap();
    set_test_network(relay, NetworkKey::UNKNOWN);
}

async fn direct_h2(fixture: &IdentityFixture) -> (FaultProxy, Owned) {
    let mut config: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(fixture)).unwrap();
    config.auth_token.clear();
    let (address, server) = start_server(config).await;
    (FaultProxy::start(address).await, server)
}

/// One session, with outer reuse on: the reply, or the terminal error.
pub(super) async fn session(relay: &RelaySettings, payload: &[u8]) -> Result<Vec<u8>, String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _target = Owned(tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut received = Vec::new();
            let _ = socket.read_to_end(&mut received).await;
            let _ = socket.write_all(&received).await;
            let _ = socket.shutdown().await;
        }
    }));
    let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = TcpStream::connect(pair.local_addr().unwrap())
        .await
        .unwrap();
    let (local, _) = pair.accept().await.unwrap();
    let settings = relay.clone();
    let tunnel = tokio::spawn(async move {
        crate::relay::secure::reuse_outer_scope(crate::relay::run_relay_tunnel(
            local,
            &settings,
            "127.0.0.1".into(),
            port,
            None,
            None,
            None,
        ))
        .await
    });
    app.write_all(payload).await.unwrap();
    let _ = app.shutdown().await;
    let mut received = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(12), app.read_to_end(&mut received))
        .await
        .expect("the application side ends");
    tokio::time::timeout(Duration::from_secs(12), tunnel)
        .await
        .expect("the session ends")
        .expect("the session does not panic")
        .map(|()| received)
        .map_err(|error| format!("{error:#}"))
}

#[tokio::test]
async fn forged_initials_before_the_handshake_move_the_session_to_the_next_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // A TLS alert code, an application-chosen TLS code and a plain transport
    // code, then what this client refuses itself. None is authenticated.
    let mut forgeries = vec![
        ("close 40", close(HANDSHAKE_FAILURE)),
        ("close 0x130", close(0x130)),
        ("close 0x0a", close(0x0a)),
    ];
    forgeries.extend(unproven_frames());
    for backend in BACKENDS {
        for (name, frames) in &forgeries {
            let fixture = IdentityFixture::new().unwrap();
            let (direct, _server) = direct_h2(&fixture).await;
            let forger = Forger::start("127.0.0.1:0".parse().unwrap(), frames.clone()).unwrap();
            let mut relay = client(&fixture, Some(failover()));
            relay.tls_backend = backend;
            quic_then_h2(&mut relay, forger.address, direct.address());
            let reply = session(&relay, b"after-forged-initial").await;
            assert!(
                forger.forged.load(Ordering::SeqCst) > 0,
                "{backend:?} {name}: the QUIC carrier was not tried first"
            );
            assert_eq!(
                reply.as_deref(),
                Ok(b"after-forged-initial".as_slice()),
                "{backend:?} {name}"
            );
            assert!(direct.forwarded() >= 1, "{backend:?} {name}");
            assert_eq!(
                inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
                Some(1),
                "{backend:?} {name}: direct H2 is not the active carrier"
            );
        }
    }
}

#[tokio::test]
async fn a_server_certificate_this_client_refused_stops_before_the_next_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        let fixture = IdentityFixture::new().unwrap();
        let foreign = IdentityFixture::new().unwrap();
        let (direct, _server) = direct_h2(&fixture).await;
        // A real QUIC server whose certificate chains to another outer CA.
        let (quic_address, _quic) = start_server(enrolled_quic_config(&foreign)).await;
        let quic = UdpForward::start(quic_address).await;
        let mut relay = client(&fixture, Some(failover()));
        relay.tls_backend = backend;
        quic_then_h2(&mut relay, quic.address, direct.address());
        let refused = session(&relay, b"foreign-certificate")
            .await
            .expect_err("an untrusted server certificate must end the session");
        assert!(quic.packets() > 0, "{backend:?}: QUIC was not tried first");
        assert_eq!(direct.accepted(), 0, "{backend:?}: {refused}");
    }
}

#[tokio::test]
async fn a_device_identity_the_authenticated_server_refused_stops_before_the_next_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in BACKENDS {
        let fixture = IdentityFixture::new().unwrap();
        let (direct, _server) = direct_h2(&fixture).await;
        let (quic_address, _quic) = start_server(enrolled_quic_config(&fixture)).await;
        let quic = UdpForward::start(quic_address).await;
        let mut relay = client(&fixture, Some(failover()));
        relay.tls_backend = backend;
        relay.inner_tls = Some(fixture.unlisted_client.clone());
        quic_then_h2(&mut relay, quic.address, direct.address());
        let refused = session(&relay, b"unlisted-device")
            .await
            .expect_err("an unlisted device must not open a session");
        assert!(quic.packets() > 0, "{backend:?}: QUIC was not tried first");
        assert_eq!(direct.accepted(), 0, "{backend:?}: {refused}");
    }
}
