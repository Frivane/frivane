//! Product entry points against real classical-only peers. No provider changes.
use super::*;
use kx_floor_fixture::Fixture;

#[tokio::test]
async fn floor_gate_device_connect_rejects_classical_before_returning_a_stream() {
    let f = Fixture::new();
    let client = Client::load(&f.client)
        .unwrap()
        .with_kx_floor_path(f.floor(1, 1));
    let acceptor = TlsAcceptor::from(f.legacy_server(false));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (client, peer) = tokio::join!(client.connect(c), acceptor.accept(s));
    assert_eq!(
        tests::group(peer.unwrap().get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    assert!(
        client.is_err(),
        "floor gate must not return an application stream"
    );
}

#[tokio::test(start_paused = true)]
async fn floor_gate_accept_rejects_classical_before_a_device_lease() {
    let f = Fixture::new();
    let server = Server::load(&f.server)
        .unwrap()
        .with_kx_floor_path(f.floor(1, 1));
    let connector = TlsConnector::from(f.legacy_client(false));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let started = tokio::time::Instant::now();
    let (peer, accepted) = tokio::join!(
        connector.connect(ServerName::try_from("inner.test").unwrap(), c),
        server.accept_with_lease(s)
    );
    assert!(started.elapsed() >= Duration::from_millis(1000));
    assert_eq!(
        tests::group(peer.unwrap().get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    assert!(
        accepted.is_err(),
        "floor gate must not issue an AuthorizationLease"
    );
    assert_eq!(server.established_sessions(), 0);
}

#[tokio::test]
async fn floor_gate_enrollment_connect_rejects_before_a_csr_session() {
    let f = Fixture::new();
    let client = f.enrollment_client().with_kx_floor_path(f.floor(1, 1));
    let acceptor = TlsAcceptor::from(f.legacy_server(true));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (client, peer) = tokio::join!(client.connect(c), acceptor.accept(s));
    assert_eq!(
        tests::group(peer.unwrap().get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    assert!(client.is_err(), "floor gate must not return a CSR Session");
}

#[tokio::test(start_paused = true)]
async fn floor_gate_enrollment_accept_rejects_before_a_csr_session() {
    let f = Fixture::new();
    let server = f
        .authority()
        .with_kx_floor_path(f.floor(1, 1), f.ca.as_bytes())
        .unwrap();
    let connector = TlsConnector::from(f.legacy_client(true));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let started = tokio::time::Instant::now();
    let (peer, accepted) = tokio::join!(
        connector.connect(ServerName::try_from("inner.test").unwrap(), c),
        server.accept(s)
    );
    assert!(started.elapsed() >= Duration::from_millis(5000));
    assert_eq!(
        tests::group(peer.unwrap().get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    assert!(
        accepted.is_err(),
        "floor gate must not return a CSR Session"
    );
}

#[tokio::test]
async fn floor_gate_rejects_missing_and_unlisted_groups_even_under_zero() {
    let f = Fixture::new();
    let gate = kx_floor_gate::Gate::pinned(f.ca.as_bytes()).with_path(f.floor(1, 0));
    let pending = rustls::ClientConnection::new(
        f.legacy_client(true),
        ServerName::try_from("inner.test").unwrap(),
    )
    .unwrap();
    assert!(gate.check(&pending).is_err());
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
    let provider = Arc::new(provider);
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(load_trust_roots(&f.client.server_ca).unwrap())
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            certificates(&f.server.cert).unwrap(),
            key(&f.server.key).unwrap(),
        )
        .unwrap();
    let connector = TlsConnector::from(Arc::new(client));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (client, server) = tokio::join!(
        connector.connect(ServerName::try_from("inner.test").unwrap(), c),
        acceptor.accept(s)
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    assert_eq!(
        tests::group(client.get_ref().1),
        Some(rustls::NamedGroup::secp256r1)
    );
    assert!(gate.check(client.get_ref().1).is_err());
    assert!(gate.check(server.get_ref().1).is_err());
}

#[tokio::test]
async fn default_floor_rejects_classical_device_connection() {
    let f = Fixture::new();
    let client = Client::load(&f.client).unwrap();
    let acceptor = TlsAcceptor::from(f.legacy_server(false));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (client, peer) = tokio::join!(client.connect(c), acceptor.accept(s));
    assert_eq!(
        tests::group(peer.unwrap().get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    let error = client.expect_err("classical fallback returned an application stream");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("X25519MLKEM768"));
}

// The group installer uses a P-256 leaf. The fixture's Ed25519 inner
// certificate is deliberately outside Chrome's outer signature schemes.
fn classical_carrier(f: &Fixture) -> TlsAcceptor {
    use rcgen::{CertificateParams, KeyPair};
    let issuer_key = KeyPair::from_pem(&f.key).unwrap();
    let issuer = CertificateParams::from_ca_cert_pem(&f.ca)
        .unwrap()
        .self_signed(&issuer_key)
        .unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["inner.test".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer, &issuer_key)
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(tests::classic_inner_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    config.send_tls13_tickets = 0;
    config.alpn_protocols = vec![b"h2".to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

/// Exercise the fleet dialer over a real H2 carrier. The outer peer only
/// supports classical X25519 in both cases.
#[tokio::test]
async fn fleet_dial_enforces_hybrid_only_inside_classical_carrier() {
    use crate::group_devices::{dial::dial_with_floor, NeighborSettings};
    use tokio::net::TcpListener;

    let f = Fixture::new();
    let paths = kx_floor_paths::FloorPaths {
        document: f.floor(2, 1),
        state: f.dir.path().join("neighbor-state.json"),
    };
    let gate = kx_floor_gate::Gate::configured(f.ca.as_bytes(), Some(&paths)).unwrap();
    for (hybrid, revision) in [(false, 2), (true, 2), (true, 1), (true, 3)] {
        f.floor(revision, 1);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = NeighborSettings {
            id: "neighbor".into(),
            address: listener.local_addr().unwrap().to_string(),
            inner_server_name: "inner.test".into(),
            inner_ca: f.client.server_ca.clone(),
            outer_server_name: "inner.test".into(),
            outer_ca: f.client.server_ca.clone(),
        };
        let outer = classical_carrier(&f);
        let inner = if hybrid {
            f.server_config(false, provider())
        } else {
            f.legacy_server(false)
        };
        let peer = async {
            let (carrier, driver) = neighbor_carrier(&listener, outer).await;
            let result = TlsAcceptor::from(inner).accept(carrier).await;
            driver.abort();
            result
        };
        let (dial, accepted) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                dial_with_floor(&node, f.client_config(false, provider()), &gate),
                peer
            )
        })
        .await
        .unwrap();
        if revision == 1 {
            let error = dial.map(|_| ()).expect_err("rollback admitted");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "inner key exchange floor rejected");
        } else if hybrid {
            assert_eq!(
                tests::group(accepted.unwrap().get_ref().1),
                Some(rustls::NamedGroup::X25519MLKEM768)
            );
            assert_eq!(
                tests::group(dial.unwrap().get_ref().1),
                Some(rustls::NamedGroup::X25519MLKEM768)
            );
        } else {
            // The local gate drops H2 immediately. The peer may lose the
            // final flight, so require the exact client-side gate error.
            if let Ok(stream) = accepted {
                assert_eq!(
                    tests::group(stream.get_ref().1),
                    Some(rustls::NamedGroup::X25519)
                );
            }
            let error = dial
                .map(|_| ())
                .expect_err("fleet dial accepted classical inner TLS");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("X25519MLKEM768"));
        }
    }
}

async fn neighbor_carrier(
    listener: &tokio::net::TcpListener,
    outer: TlsAcceptor,
) -> (
    grpc_io::GrpcIo<crate::h2_stream::H2Stream>,
    tokio::task::JoinHandle<()>,
) {
    use crate::h2_stream::H2Stream;
    use grpc_io::GrpcIo;
    let (tcp, _) = listener.accept().await.unwrap();
    let tls = outer.accept(tcp).await.unwrap();
    assert_eq!(
        tests::group(tls.get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    let mut connection = h2::server::handshake(tls).await.unwrap();
    let (request, mut response) = connection.accept().await.unwrap().unwrap();
    let send = response
        .send_response(http::Response::new(()), false)
        .unwrap();
    let carrier = GrpcIo::new(H2Stream::new(send, request.into_body()));
    let driver = tokio::spawn(async move { while let Some(Ok(_)) = connection.accept().await {} });
    (carrier, driver)
}

#[path = "startup_floor_tests.rs"]
mod startup_floor_tests;
