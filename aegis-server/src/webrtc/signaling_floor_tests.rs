use super::*;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn endpoints() -> (TlsAcceptor, RootCertStore) {
    let identity = rcgen::generate_simple_self_signed(vec!["broker.test".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(identity.cert.der().clone()).unwrap();
    let mut server = ServerConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
    server.send_tls13_tickets = 0;
    let acceptor = TlsAcceptor::from(Arc::new(server));
    (acceptor, roots)
}

fn connector(
    roots: &RootCertStore,
    group: &'static dyn rustls::crypto::SupportedKxGroup,
) -> TlsConnector {
    let mut provider = (*aegis_core::tls_provider::relay()).clone();
    provider.kx_groups = vec![group];
    let client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    TlsConnector::from(Arc::new(client))
}

async fn observe_close(
    group: &'static dyn rustls::crypto::SupportedKxGroup,
    payload: &[u8],
) -> Duration {
    let (acceptor, roots) = endpoints();
    let connector = connector(&roots, group);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (s, _) = listener.accept().await.unwrap();
    let peer = async {
        let name = rustls::pki_types::ServerName::try_from("broker.test").unwrap();
        let mut tls = connector.connect(name, c).await.unwrap();
        let negotiated = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
        assert_eq!(negotiated.name(), group.name());
        let started = tokio::time::Instant::now();
        tls.write_all(payload).await.unwrap();
        tls.flush().await.unwrap();
        // Raw EOF distinguishes a FIN from a reset, alert or application reply.
        assert_eq!(tls.get_mut().0.read(&mut [0]).await.unwrap(), 0);
        started.elapsed()
    };
    let server = async {
        let admitted = accept_signaling(&acceptor, s).await;
        assert_eq!(
            admitted.is_some(),
            group.name() == NamedGroup::X25519MLKEM768
        );
        if let Some(tls) = admitted {
            let broker = OwnedBroker::new(
                aegis_webrtc::AdmissionKey::from_bytes([1; 32]).unwrap(),
                aegis_webrtc::AdmissionKey::from_bytes([2; 32]).unwrap(),
                BrokerLimits::default(),
            )
            .unwrap();
            let _ = broker.serve_tls(tls).await;
        }
    };
    tokio::join!(peer, server).0
}

#[tokio::test]
async fn signaling_floor_matches_idle_and_malformed_close() {
    for payload in [b"".as_slice(), b"GET / HTTP/1.1\r\n\r\n"] {
        let (hybrid, classic, p256) = tokio::join!(
            observe_close(X25519MLKEM768, payload),
            observe_close(X25519, payload),
            observe_close(SECP256R1, payload)
        );
        let tolerance = Duration::from_millis(250);
        for elapsed in [hybrid, classic, p256] {
            assert!(
                elapsed.abs_diff(hybrid) < tolerance,
                "{elapsed:?} vs {hybrid:?}"
            );
            if payload.is_empty() {
                assert!(elapsed >= Duration::from_secs(5));
                assert!(elapsed < Duration::from_secs(5) + tolerance);
            } else {
                assert!(elapsed < tolerance, "{elapsed:?}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn signaling_floor_releases_permit_on_eof() {
    let (acceptor, roots) = endpoints();
    let connector = connector(&roots, X25519);
    let slots = Arc::new(Semaphore::new(1));
    let permit = slots.clone().try_acquire_owned().unwrap();
    let (c, s) = tokio::io::duplex(128 * 1024);
    let peer = async {
        let name = rustls::pki_types::ServerName::try_from("broker.test").unwrap();
        let tls = connector.connect(name, c).await.unwrap();
        assert_eq!(slots.available_permits(), 0);
        drop(tls);
        let _next = tokio::time::timeout(Duration::from_millis(100), slots.acquire())
            .await
            .unwrap()
            .unwrap();
    };
    let server = async move {
        let _permit = permit;
        assert!(accept_signaling(&acceptor, s).await.is_none());
    };
    tokio::join!(peer, server);
}
