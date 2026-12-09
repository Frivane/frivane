use super::*;
#[cfg(unix)]
use aegis_core::https_bridge::{ClientSettings as BridgeSettings, Gate, ServerSettings};
use aegis_core::{secure_channel::ClientSettings, TunnelTransportFamily};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn settings() -> RelaySettings {
    RelaySettings {
        server_name: "localhost".into(),
        ca_cert: Some("/nonexistent/outer-ca.pem".into()),
        inner_tls: Some(ClientSettings {
            kx_floor: None,
            server_name: "origin.test".into(),
            server_ca: "/nonexistent/inner-ca.pem".into(),
            cert: "/nonexistent/device.pem".into(),
            key: "/nonexistent/device.key".into(),
        }),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
        tls_backend: RelayTlsBackend::Rustls,
        ..Default::default()
    }
}

#[test]
fn public_rustls_builder_refuses_a_signed_browser_identity() {
    let mut relay = settings();
    relay.browser_profile_id = Some(aegis_chrome_profile::active_browser_profile_id().into());
    let Err(error) = client_config_with_roots(
        &relay,
        &[b"h2".to_vec()],
        true,
        true,
        RootCertStore::empty(),
    ) else {
        panic!("signed identity cannot construct rustls ClientHello");
    };
    assert!(error.to_string().contains("signed browser profile"));
}

#[cfg(feature = "chrome-like-tls")]
#[test]
fn explicit_unqualified_profile_refuses_before_tls_setup() {
    let mut relay = settings();
    relay.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
    relay.browser_profile_id = Some("chrome-158.0.8127.18-unqualified".into());
    let Err(error) = enrolled_outer_connector(&relay, RootCertStore::empty(), false) else {
        panic!("unknown profile must refuse before connector creation");
    };
    assert!(
        error
            .to_string()
            .contains("unsupported browser profile identity"),
        "unexpected refusal stage: {error}"
    );
}

#[cfg(unix)]
#[test]
fn held_bridge_request_survives_file_removal_and_matches_live_gate() {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bridge.key");
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.write_all(&[b'a'; 64]).unwrap();
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .unwrap();
    let bridge = BridgeSettings {
        authority: "bridge.test".into(),
        path: "/private/stream".into(),
        enrollment_path: "/private/enroll".into(),
        credential_file: path.clone(),
    };
    let gate = Gate::load(&ServerSettings {
        carrier: bridge.clone(),
        site_html: "<title>Fixture</title>".into(),
    })
    .unwrap();
    let held = Credential::from_captured_bytes(&[b'a'; 64]).unwrap();
    std::fs::remove_file(&path).unwrap();
    let mut relay = settings();
    relay.server_name = "bridge.test".into();
    relay.https_bridge = Some(bridge);
    assert!(relay
        .https_bridge
        .as_ref()
        .unwrap()
        .load_credential()
        .is_err());
    let traffic = h2_carrier_request_from_held(&relay, Some(&held), Purpose::Traffic).unwrap();
    assert!(gate.admits(&traffic, Purpose::Traffic));
    assert!(!gate.admits(&traffic, Purpose::Enrollment));
    assert!(traffic.headers().get(KEY_HEADER).unwrap().is_sensitive());
    let enrollment =
        h2_carrier_request_from_held(&relay, Some(&held), Purpose::Enrollment).unwrap();
    assert!(gate.admits(&enrollment, Purpose::Enrollment));
    assert!(h2_carrier_request_from_held(&relay, None, Purpose::Traffic).is_err());
    let wrong = Credential::from_captured_bytes(&[b'b'; 64]).unwrap();
    let wrong = h2_carrier_request_from_held(&relay, Some(&wrong), Purpose::Traffic).unwrap();
    assert!(!gate.admits(&wrong, Purpose::Traffic));
}

#[tokio::test]
async fn prepared_connector_dials_with_held_ca_after_source_mutation() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut ca = cert.cert.pem().into_bytes();
    let connector = explicit_h2_connector_from_pem(&settings(), &ca).unwrap();
    ca.fill(0);

    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
        )
        .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let mut bytes = [0; 4];
        tls.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");
        tls.write_all(b"pong").await.unwrap();
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
    assert_eq!(tls.backend(), RelayTlsBackend::Rustls);
    tls.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    tls.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"pong");
    server.await.unwrap();
}

/// The shipped rustls outer client (ring, no ML-KEM) reaches the relay's
/// own outer TLS, as the relay loads it, on X25519 in one round trip. The
/// relay's hybrid preference leaves this ClientHello as it was.
#[cfg(unix)]
#[tokio::test]
async fn rustls_outer_client_still_gets_x25519_from_the_relay() {
    use std::os::unix::fs::PermissionsExt;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (dir.path().join("relay.pem"), dir.path().join("relay.key"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(
        aegis_server::tls::load_server_config(&cert_path, &key_path).unwrap(),
    );
    let connector =
        explicit_h2_connector_from_pem(&settings(), cert.cert.pem().as_bytes()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let state = tls.get_ref().1;
        let observed = (
            state.negotiated_key_exchange_group().map(|g| g.name()),
            state.handshake_kind(),
        );
        let mut bytes = [0; 4];
        tls.read_exact(&mut bytes).await.unwrap();
        tls.write_all(b"pong").await.unwrap();
        observed
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.backend(), RelayTlsBackend::Rustls);
    tls.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    tls.read_exact(&mut bytes).await.unwrap();
    assert_eq!(
        server.await.unwrap(),
        (
            Some(rustls::NamedGroup::X25519),
            Some(rustls::HandshakeKind::Full)
        )
    );
}

#[test]
fn prepared_connector_refuses_file_ech_and_bad_held_ca() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut with_file_ech = settings();
    with_file_ech.ech_config_list = Some("/nonexistent/ech.bin".into());
    assert!(explicit_h2_connector_from_pem(&with_file_ech, cert.cert.pem().as_bytes()).is_err());
    assert!(explicit_h2_connector_from_pem(&settings(), b"invalid certificate").is_err());
    assert!(explicit_h2_connector_from_pem(&settings(), &vec![b'X'; 1_048_577]).is_err());
}
