//! Compatibility and fail-closed matrix on the four product entry points.
use super::*;
use kx_floor_fixture::Fixture;

struct Endpoints {
    client: Client,
    server: Server,
    enrollment: enrollment_tls::Client,
    authority: enrollment_tls::Authority,
}

impl Endpoints {
    fn new(f: &Fixture, path: Option<PathBuf>) -> Self {
        let mut endpoints = Self {
            client: Client::load(&f.client).unwrap(),
            server: Server::load(&f.server).unwrap(),
            enrollment: f.enrollment_client(),
            authority: f.authority(),
        };
        if let Some(path) = path {
            endpoints.client = endpoints.client.with_kx_floor_path(path.clone());
            endpoints.server = endpoints.server.with_kx_floor_path(path.clone());
            endpoints.enrollment = endpoints.enrollment.with_kx_floor_path(path.clone());
            endpoints.authority = endpoints
                .authority
                .with_kx_floor_path(path, f.ca.as_bytes())
                .unwrap();
        }
        endpoints
    }

    async fn assert_policy(&self, f: &Fixture, valid: bool) {
        self.check_peers(f, tests::classic_inner_provider(), false)
            .await;
        self.check_peers(f, provider(), valid).await;
    }

    async fn check_peers(
        &self,
        f: &Fixture,
        crypto: Arc<rustls::crypto::CryptoProvider>,
        allowed: bool,
    ) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let client = self.client.clone();
            let server = self.server.clone();
            let enrollment = self.enrollment.clone();
            let authority = self.authority.clone();
            let (c, s) = tokio::io::duplex(128 * 1024);
            let acceptor = TlsAcceptor::from(f.server_config(false, crypto.clone()));
            let (client, peer) = tokio::join!(client.connect(c), acceptor.accept(s));
            let mut peer = peer.unwrap();
            assert_eq!(client.is_ok(), allowed, "device connect");
            let refusal = client.as_ref().err().map(io::Error::kind);
            if let Ok(mut client) = client {
                record(&mut client, &mut peer).await;
            }

            let (c, s) = tokio::io::duplex(128 * 1024);
            let connector = TlsConnector::from(f.client_config(false, crypto.clone()));
            let (peer, server) = tokio::join!(
                handshake(connector, c, allowed),
                server.accept_with_lease(s)
            );
            assert_eq!(server.is_ok(), allowed, "device accept/lease");
            assert_eq!(server.as_ref().err().map(io::Error::kind), refusal);
            if let Ok((mut server, lease)) = server {
                assert_eq!(
                    lease.device(),
                    hex::decode(&f.server.allowed_client_sha256[0])
                        .unwrap()
                        .as_slice()
                );
                record(&mut peer.unwrap(), &mut server).await;
            }
            assert_eq!(self.server.established_sessions(), 0);

            let (c, s) = tokio::io::duplex(128 * 1024);
            let acceptor = TlsAcceptor::from(f.server_config(true, crypto.clone()));
            let (client, peer) = tokio::join!(enrollment.connect(c), acceptor.accept(s));
            let mut peer = peer.unwrap();
            assert_eq!(client.is_ok(), allowed, "enrollment connect");
            let refusal = client.as_ref().err().map(io::Error::kind);
            if let Ok(mut client) = client {
                record(&mut client, &mut peer).await;
            }

            let (c, s) = tokio::io::duplex(128 * 1024);
            let connector = TlsConnector::from(f.client_config(true, crypto.clone()));
            let (peer, server) =
                tokio::join!(handshake(connector, c, allowed), authority.accept(s));
            assert_eq!(server.is_ok(), allowed, "enrollment accept");
            assert_eq!(server.as_ref().err().map(io::Error::kind), refusal);
            if let Ok(mut server) = server {
                record(&mut peer.unwrap(), &mut server).await;
            }
        })
        .await
        .expect("bounded floor matrix");
    }
}

// Disconnect refused peers after TLS. Separate idle-peer tests verify
// the full hold while the carrier stays open.
async fn handshake(
    connector: TlsConnector,
    carrier: tokio::io::DuplexStream,
    allowed: bool,
) -> Option<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
    let tls = connector.connect(name(), carrier).await.unwrap();
    allowed.then_some(tls)
}

fn name() -> ServerName<'static> {
    ServerName::try_from("inner.test").unwrap()
}

async fn record<C, S>(client: &mut C, server: &mut S)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(b"csr/OpenRequest").await.unwrap();
    client.flush().await.unwrap();
    let mut bytes = [0; 15];
    server.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"csr/OpenRequest");
}

#[tokio::test]
async fn floor_unset_and_signed_zero_only_admit_hybrid_records() {
    let f = Fixture::new();
    Endpoints::new(&f, None).assert_policy(&f, true).await;
    Endpoints::new(&f, Some(f.floor(1, 0)))
        .assert_policy(&f, true)
        .await;
}

#[tokio::test]
async fn floor_clones_share_revisions_without_restoring_classical() {
    let f = Fixture::new();
    let path = f.floor(1, 0);
    let endpoints = Endpoints::new(&f, Some(path));
    endpoints.assert_policy(&f, true).await;
    f.floor(2, 1);
    endpoints.assert_policy(&f, true).await;
    for (revision, minimum, allowed) in [
        (1, 0, false),
        (2, 0, false),
        (2, 1, true),
        (3, 0, true),
        (2, 1, false),
    ] {
        f.floor(revision, minimum);
        endpoints.assert_policy(&f, allowed).await;
    }
}

#[tokio::test]
async fn floor_configured_errors_never_fall_back_to_the_previous_zero() {
    let f = Fixture::new();
    let path = f.floor(1, 0);
    let endpoints = Endpoints::new(&f, Some(path.clone()));
    endpoints.assert_policy(&f, true).await;
    std::fs::remove_file(&path).unwrap();
    endpoints.assert_policy(&f, false).await;
    std::fs::create_dir(&path).unwrap();
    endpoints.assert_policy(&f, false).await;
    std::fs::remove_dir(&path).unwrap();
    for bytes in [b"{}".to_vec(), vec![b' '; kx_floor::MAX_DOCUMENT_BYTES + 1]] {
        std::fs::write(&path, bytes).unwrap();
        endpoints.assert_policy(&f, false).await;
    }
    let other = Fixture::new();
    let foreign = std::fs::read(other.floor(9, 0)).unwrap();
    std::fs::write(&path, foreign).unwrap();
    endpoints.assert_policy(&f, false).await;
    let now = registry::unix_now().unwrap();
    for (before, after, allowed) in [(now - 100, now - 1, false), (now + 100, now + 200, true)] {
        let statement = kx_floor::KxFloor::sign(
            f.ca.as_bytes(),
            f.key.as_bytes(),
            9,
            1,
            before,
            after,
            before,
        )
        .unwrap();
        std::fs::write(&path, serde_json::to_vec(&statement).unwrap()).unwrap();
        endpoints.assert_policy(&f, allowed).await;
    }
    f.floor(1, 0);
    endpoints.assert_policy(&f, false).await;
    f.floor(10, 0);
    endpoints.assert_policy(&f, true).await;
}

#[tokio::test]
async fn floor_strict_hybrid_still_transfers_data_and_enrollment_records() {
    let f = Fixture::new();
    let endpoints = Endpoints::new(&f, Some(f.floor(1, 1)));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (c, s) = tokio::join!(
        endpoints.client.connect(c),
        endpoints.server.accept_with_lease(s)
    );
    let (mut client, (mut server, _lease)) = (c.unwrap(), s.unwrap());
    assert_eq!(
        tests::group(client.get_ref().1),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    record(&mut client, &mut server).await;
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (c, s) = tokio::join!(
        endpoints.enrollment.connect(c),
        endpoints.authority.accept(s)
    );
    record(&mut c.unwrap(), &mut s.unwrap()).await;
}

#[tokio::test]
async fn floor_held_and_captured_keys_use_the_original_ca_snapshot() {
    let f = Fixture::new();
    let roots = std::fs::read(&f.client.server_ca).unwrap();
    let cert = std::fs::read(&f.client.cert).unwrap();
    let private = credential(&f.client.key, true).unwrap();
    let signing_key = provider()
        .key_provider
        .load_private_key(key(&f.client.key).unwrap())
        .unwrap();
    let clients = [
        Client::from_captured_pem(&f.client, &roots, &cert, &private).unwrap(),
        Client::from_signing_key("inner.test", &roots, &cert, signing_key).unwrap(),
    ];
    let config = f.legacy_server(false);
    let hybrid = TlsAcceptor::from(f.server_config(false, provider()));
    let other = Fixture::new();
    std::fs::write(&f.client.server_ca, other.ca.as_bytes()).unwrap();
    for client in clients {
        let client = client.with_kx_floor_path(f.floor(1, 1));
        let (c, s) = tokio::io::duplex(128 * 1024);
        let acceptor = TlsAcceptor::from(config.clone());
        let (c, peer) = tokio::join!(client.connect(c), acceptor.accept(s));
        assert!(peer.is_ok());
        assert!(c.is_err());
        // A higher floor-zero statement by the original CA must still work
        // after its pathname has been replaced with a foreign CA.
        f.floor(2, 0);
        let (c, s) = tokio::io::duplex(128 * 1024);
        let (c, peer) = tokio::join!(client.connect(c), acceptor.accept(s));
        assert!(peer.is_ok());
        assert!(c.is_err());
        let (c, s) = tokio::io::duplex(128 * 1024);
        let (c, peer) = tokio::join!(client.connect(c), hybrid.accept(s));
        record(&mut c.unwrap(), &mut peer.unwrap()).await;
        let foreign = std::fs::read(other.floor(3, 0)).unwrap();
        std::fs::write(f.dir.path().join("floor.json"), foreign).unwrap();
        let (c, s) = tokio::io::duplex(128 * 1024);
        let (c, peer) = tokio::join!(client.connect(c), hybrid.accept(s));
        assert!(peer.is_ok());
        assert!(c.is_err());
    }
}

#[tokio::test]
async fn floor_r2_restart_rejects_an_older_authentic_file_and_equivocation() {
    let f = Fixture::new();
    let path = f.floor(1, 0);
    let older = std::fs::read(&path).unwrap();
    Endpoints::new(&f, Some(path.clone()))
        .assert_policy(&f, true)
        .await;
    f.floor(2, 1);
    Endpoints::new(&f, Some(path.clone()))
        .assert_policy(&f, true)
        .await;
    // All four objects have been dropped. Only durable state may remember 2.
    std::fs::write(&path, older).unwrap();
    Endpoints::new(&f, Some(path.clone()))
        .assert_policy(&f, false)
        .await;
    f.floor(2, 0);
    Endpoints::new(&f, Some(path.clone()))
        .assert_policy(&f, false)
        .await;
    f.floor(3, 0);
    Endpoints::new(&f, Some(path)).assert_policy(&f, true).await;
}

#[tokio::test]
async fn floor_r2_new_unset_peer_completes_hybrid_with_strict_peer() {
    let f = Fixture::new();
    let unset = Endpoints::new(&f, None);
    let strict = Endpoints::new(&f, Some(f.floor(1, 1)));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (c, s) = tokio::join!(unset.client.connect(c), strict.server.accept_with_lease(s));
    let (mut client, (mut server, _lease)) = (c.unwrap(), s.unwrap());
    assert_eq!(
        tests::group(client.get_ref().1),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    record(&mut client, &mut server).await;
    unset.assert_policy(&f, true).await;
    strict.assert_policy(&f, true).await;
}
