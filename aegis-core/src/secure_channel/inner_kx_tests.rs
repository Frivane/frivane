//! Inner application admission after a real TLS handshake.
use super::*;

async fn exchange_one_message<C, S>(client: &mut C, server: &mut S)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(b"inner").await.unwrap();
    client.flush().await.unwrap();
    let mut bytes = [0u8; 5];
    server.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"inner");
}

/// Current device and current relay: the hybrid group, in one round trip.
#[tokio::test]
async fn inner_tls_negotiates_x25519mlkem768_between_current_peers() {
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let (c, s) = tokio::io::duplex(16 * 1024);
    let (client_tls, server_tls) = tokio::join!(client.connect(c), server.accept(s));
    let (mut client_tls, mut server_tls) = (client_tls.unwrap(), server_tls.unwrap());
    for (side, negotiated, kind) in [
        (
            "device",
            group(client_tls.get_ref().1),
            client_tls.get_ref().1.handshake_kind(),
        ),
        (
            "relay",
            group(server_tls.get_ref().1),
            server_tls.get_ref().1.handshake_kind(),
        ),
    ] {
        assert_eq!(
            negotiated,
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{side} key exchange"
        );
        assert_eq!(kind, Some(rustls::HandshakeKind::Full), "{side} handshake");
    }
    exchange_one_message(&mut client_tls, &mut server_tls).await;
}

#[tokio::test]
async fn inner_tls_current_relay_refuses_classic_device() {
    let f = fixture();
    let server = Server::load(&f.server).unwrap();
    let mut classic = ClientConfig::builder_with_provider(classic_inner_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(load_trust_roots(&f.client.server_ca).unwrap())
        .with_client_auth_cert(
            certificates(&f.client.cert).unwrap(),
            key(&f.client.key).unwrap(),
        )
        .unwrap();
    classic.resumption = rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(classic));
    let (c, s) = tokio::io::duplex(16 * 1024);
    let (client_tls, server_tls) = tokio::join!(
        connector.connect("inner.test".to_owned().try_into().unwrap(), c),
        server.accept(s)
    );
    let client_tls = client_tls.unwrap();
    assert_eq!(
        group(client_tls.get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    assert_eq!(
        client_tls.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let error = server_tls.expect_err("inner X25519 must fail");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("X25519MLKEM768"));
}

#[tokio::test]
async fn inner_tls_current_device_refuses_classic_relay() {
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(load_trust_roots(&f.server.client_ca).unwrap()),
        classic_inner_provider(),
    )
    .build()
    .unwrap();
    let mut classic = ServerConfig::builder_with_provider(classic_inner_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            certificates(&f.server.cert).unwrap(),
            key(&f.server.key).unwrap(),
        )
        .unwrap();
    classic.send_tls13_tickets = 0;
    let acceptor = TlsAcceptor::from(Arc::new(classic));
    let (c, s) = tokio::io::duplex(16 * 1024);
    let (client_tls, server_tls) = tokio::join!(client.connect(c), acceptor.accept(s));
    let server_tls = server_tls.unwrap();
    assert_eq!(
        group(server_tls.get_ref().1),
        Some(rustls::NamedGroup::X25519)
    );
    assert_eq!(
        server_tls.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let error = client_tls.expect_err("inner X25519 must fail");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("X25519MLKEM768"));
}
