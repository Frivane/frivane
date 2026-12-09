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

#[tokio::test]
async fn floor_gate_accept_rejects_classical_before_a_device_lease() {
    let f = Fixture::new();
    let server = Server::load(&f.server)
        .unwrap()
        .with_kx_floor_path(f.floor(1, 1));
    let connector = TlsConnector::from(f.legacy_client(false));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (peer, accepted) = tokio::join!(
        connector.connect(ServerName::try_from("inner.test").unwrap(), c),
        server.accept_with_lease(s)
    );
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

#[tokio::test]
async fn floor_gate_enrollment_accept_rejects_before_a_csr_session() {
    let f = Fixture::new();
    let server = f
        .authority()
        .with_kx_floor_path(f.floor(1, 1), f.ca.as_bytes())
        .unwrap();
    let connector = TlsConnector::from(f.legacy_client(true));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (peer, accepted) = tokio::join!(
        connector.connect(ServerName::try_from("inner.test").unwrap(), c),
        server.accept(s)
    );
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
