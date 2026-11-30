//! The held enrolled QUIC client (the macOS provider's path) against a close
//! it received before authentication and a certificate it refused itself.

use super::*;

#[path = "../forged_quic_close.rs"]
mod forged_close;

const BACKENDS: [aegis_core::RelayTlsBackend; 2] = [
    aegis_core::RelayTlsBackend::Rustls,
    aegis_core::RelayTlsBackend::ChromeLikeExperimental,
];

fn held(backend: aegis_core::RelayTlsBackend) -> PreparedQuicClient {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
    let (pem, key) = (cert.cert.pem(), cert.key_pair.serialize_pem());
    PreparedQuicClient::from_held_for_backend(
        pem.as_bytes(),
        pem.as_bytes(),
        key.as_bytes(),
        backend,
    )
    .unwrap()
}

async fn refusal(client: &PreparedQuicClient, peer: SocketAddr) -> anyhow::Error {
    client
        .connect(
            peer,
            "relay.test",
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            Duration::from_secs(5),
            Arc::new(()),
        )
        .await
        .err()
        .expect("this peer cannot open the held carrier")
}

/// A close received before the handshake completes is forgeable by anyone who
/// sees the client Initial, whatever its code: a carrier failure, not a trust
/// decision.
#[tokio::test]
async fn a_forged_close_is_a_carrier_failure() {
    for backend in BACKENDS {
        for code in [forged_close::HANDSHAKE_FAILURE, 0x130, 0x0a] {
            let client = held(backend);
            let forger = forged_close::Forger::start(
                "127.0.0.1:0".parse().unwrap(),
                forged_close::close(code),
            )
            .unwrap();
            let error = refusal(&client, forger.address).await;
            assert!(forger.forged.load(std::sync::atomic::Ordering::SeqCst) > 0);
            assert_eq!(
                pre_auth_transport_failure(&error),
                Some(false),
                "{backend:?} {code:#x}: {error:#}"
            );
            assert!(
                error
                    .chain()
                    .find_map(aegis_core::outer_tls_refusal::find)
                    .is_none(),
                "{backend:?} {code:#x}: an unauthenticated close names no relay key"
            );
        }
    }
}

/// So is a message or a frame this client refuses before the peer proved
/// anything: it is as forgeable as a close.
#[tokio::test]
async fn a_forged_server_hello_is_a_carrier_failure() {
    for backend in BACKENDS {
        for (name, frames) in forged_close::unproven_frames() {
            let client = held(backend);
            let forger =
                forged_close::Forger::start("127.0.0.1:0".parse().unwrap(), frames).unwrap();
            let error = refusal(&client, forger.address).await;
            assert_eq!(
                pre_auth_transport_failure(&error),
                Some(false),
                "{backend:?} {name}: {error:#}"
            );
        }
    }
}

/// The certificate verdict is this client's own: it stays terminal.
#[tokio::test]
async fn a_certificate_refused_here_is_not_a_carrier_failure() {
    for backend in BACKENDS {
        let client = held(backend);
        let other = rcgen::generate_simple_self_signed(vec!["relay.test".to_string()]).unwrap();
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![other.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(other.key_pair.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            if let Some(incoming) = server.accept().await {
                let _ = incoming.await;
            }
        });
        let error = refusal(&client, address).await;
        assert_eq!(
            pre_auth_transport_failure(&error),
            None,
            "{backend:?}: {error:#}"
        );
        accept.abort();
    }
}
