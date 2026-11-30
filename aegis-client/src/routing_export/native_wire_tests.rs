//! Paired native rustls/H2 transport regression, not an installed packet capture.
use super::*;
use crate::{endpoint_learner::Registry, relay_endpoint_policy::EndpointId};
use aegis_core::{
    h2_stream::H2Stream, secure_channel::grpc_io::GrpcIo, RelayEndpointBanditSettings,
};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

// Capture a genuine ephemeral exchange once, then hold its entropy fixed in
// the paired execution. No deterministic crypto is available in product builds.
type KeyMaterial = (Vec<u8>, Vec<u8>, Vec<u8>);
#[derive(Debug, Default)]
struct Exchange(Mutex<Option<KeyMaterial>>);
#[derive(Debug)]
struct Group(Arc<Exchange>);
struct Key {
    exchange: Arc<Exchange>,
    real: Option<Box<dyn ActiveKeyExchange>>,
    public: Vec<u8>,
}
impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let held = self.0 .0.lock().unwrap();
        let (real, public) = if let Some((public, _, _)) = held.as_ref() {
            (None, public.clone())
        } else {
            let real = rustls::crypto::ring::kx_group::X25519.start()?;
            let public = real.pub_key().to_vec();
            (Some(real), public)
        };
        Ok(Box::new(Key {
            exchange: self.0.clone(),
            real,
            public,
        }))
    }
    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519
    }
}
impl ActiveKeyExchange for Key {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if let Some(real) = self.real {
            let secret = real.complete(peer)?;
            *self.exchange.0.lock().unwrap() =
                Some((self.public, peer.to_vec(), secret.secret_bytes().to_vec()));
            Ok(secret)
        } else {
            let held = self.exchange.0.lock().unwrap();
            let (_, original_peer, secret) = held.as_ref().unwrap();
            assert_eq!(peer, original_peer, "paired peer key changed");
            Ok(SharedSecret::from(secret.as_slice()))
        }
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519
    }
}

#[derive(Debug)]
struct Entropy(std::sync::atomic::AtomicU64);
impl rustls::crypto::SecureRandom for Entropy {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use sha2::{Digest, Sha256};
        for chunk in bytes.chunks_mut(32) {
            let n = self.0.fetch_add(1, Ordering::Relaxed);
            chunk.copy_from_slice(&Sha256::digest(n.to_be_bytes())[..chunk.len()]);
        }
        Ok(())
    }
}
fn provider(exchange: Arc<Exchange>) -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    // Leaked only for the duration of this test executable: rustls requires
    // static provider traits. Each peer/run has its own entropy cursor.
    p.secure_random = Box::leak(Box::new(Entropy(std::sync::atomic::AtomicU64::new(0))));
    p.kx_groups = vec![Box::leak(Box::new(Group(exchange)))];
    Arc::new(p)
}

type Trace = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;
struct Wire {
    io: tokio::io::DuplexStream,
    trace: Trace,
    origin: tokio::time::Instant,
}
impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, b)
    }
}
impl AsyncWrite for Wire {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_write(cx, b) {
            Poll::Ready(Ok(n)) => {
                this.trace
                    .lock()
                    .unwrap()
                    .push((this.origin.elapsed().as_nanos() as u64, b[..n].to_vec()));
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

async fn run(
    identity: &rcgen::CertifiedKey,
    exchanges: &[Arc<Exchange>; 2],
    export: Option<Arc<RoutingExport>>,
    refuse: bool,
) -> [Vec<(u64, Vec<u8>)>; 2] {
    let policy = RelayEndpointBanditSettings {
        algorithm: aegis_core::brain::recent_routes::paper_bandit::PaperAlgorithm::SlidingWindow {
            rounds: 16,
            xi: 1.0,
        },
        max_profiles: 4,
        max_contexts_per_profile: 4,
        pre_auth_block_ms: 1000,
        dependency_policy: None,
        topology_snapshot: None,
    };
    let state = Registry::default()
        .admit([1; 32], [2; 32], &policy)
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut learner = crate::endpoint_learner::EndpointLearner::from_admitted(
        state,
        vec![EndpointId(0)],
        policy,
        [1; 32],
        deadline,
        1,
    );
    if let Some(export) = export {
        learner = learner.with_research_export(export);
    }
    learner.rank(&[EndpointId(0)], Instant::now()).unwrap();
    let ticket = learner.begin_attempt(EndpointId(0), deadline).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider(exchanges[0].clone()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = rustls::ServerConfig::builder_with_provider(provider(exchanges[1].clone()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    server.send_tls13_tickets = 0;
    let traces: [Trace; 2] = std::array::from_fn(|_| Arc::default());
    let origin = tokio::time::Instant::now();
    let (c, s) = tokio::io::duplex(65536);
    let connector = crate::prepared_outer_tls::OuterConnector::from(
        tokio_rustls::TlsConnector::from(Arc::new(client)),
    );
    let (c, s) = tokio::join!(
        connector.connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            Wire {
                io: c,
                trace: traces[0].clone(),
                origin
            }
        ),
        tokio_rustls::TlsAcceptor::from(Arc::new(server)).accept(Wire {
            io: s,
            trace: traces[1].clone(),
            origin
        })
    );
    let c = c.unwrap();
    assert_eq!(c.alpn_protocol(), Some(b"h2".as_slice()));
    let client = async {
        let (mut sender, driver) = crate::prepared_outer_tls::secure_carrier_h2_builder()
            .handshake(c)
            .await
            .unwrap();
        let request = crate::prepared_outer_tls::h2_carrier_request_from_held(
            &aegis_core::RelaySettings {
                server: "127.0.0.1:443".into(),
                server_name: "localhost".into(),
                ..Default::default()
            },
            None,
            aegis_core::https_bridge::Purpose::Traffic,
        )
        .unwrap();
        let (response, send) = sender.send_request(request, false).unwrap();
        let application = async {
            let response = response.await.unwrap();
            if refuse {
                assert_eq!(response.status(), 403);
                ticket.terminal_failure();
                return;
            }
            assert_eq!(response.status(), 200);
            let mut stream = GrpcIo::new(H2Stream::new(send, response.into_body()));
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            ticket.accepted_sent();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            ticket.observed_response();
            stream.shutdown().await.unwrap();
        };
        tokio::pin!(driver);
        tokio::select! { biased;
            () = application => {},
            result = &mut driver => panic!("premature native H2 driver: {result:?}"),
        }
    };
    let server = async {
        let mut h2 = h2::server::handshake(s.unwrap()).await.unwrap();
        let (request, mut response) = h2.accept().await.unwrap().unwrap();
        let application = async {
            tokio::time::sleep(Duration::from_millis(7)).await;
            let send = response
                .send_response(
                    http::Response::builder()
                        .status(if refuse { 403 } else { 200 })
                        .body(())
                        .unwrap(),
                    refuse,
                )
                .unwrap();
            if !refuse {
                let mut stream = GrpcIo::new(H2Stream::new(send, request.into_body()));
                let mut ping = [0; 4];
                stream.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"ping");
                tokio::time::sleep(Duration::from_millis(11)).await;
                stream.write_all(b"pong").await.unwrap();
                stream.shutdown().await.unwrap();
            }
            std::future::pending::<()>().await;
        };
        tokio::select! { biased;
            () = application => unreachable!(),
            _ = h2.accept() => {},
        }
    };
    within_attempt(&ticket, async {
        tokio::pin!(server);
        tokio::select! { biased;
            () = client => {},
            () = &mut server => panic!("premature server termination"),
        }
    })
    .await;
    assert_eq!(learner.state().lock().unwrap().estimator.rounds(), 1);
    std::array::from_fn(|i| traces[i].lock().unwrap().clone())
}

async fn paired_native_wire_cases() {
    // Ed25519 signatures are deterministic; the identity is held across each
    // pair. Real TLS record encryption and native Chrome-profile H2 stay active.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let identity = rcgen::CertifiedKey {
        cert,
        key_pair: key,
    };
    for refuse in [false, true] {
        let exchanges = std::array::from_fn(|_| Arc::new(Exchange::default()));
        let off = run(&identity, &exchanges, None, refuse).await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("routing.jsonl");
        let export = Arc::new(
            RoutingExport::open(&ExportConfig {
                path: path.clone(),
                max_bytes: 65536,
                works: vec![Work::NonStationaryBandits],
            })
            .unwrap(),
        );
        let on = run(&identity, &exchanges, Some(export), refuse).await;
        assert!(
            off == on,
            "encrypted writes / virtual timestamps changed (refuse={refuse})"
        );
        for direction in &on {
            assert!(!direction.is_empty());
        }
        assert!(on[1].iter().any(|(ns, _)| *ns >= 7_000_000));
        let rows = std::fs::read_to_string(path).unwrap();
        assert!(rows.contains("\"outcome\""));
        assert!(!rows.contains("ping") && !rows.contains("pong") && !rows.contains("127.0.0.1"));
    }
}

#[tokio::test(start_paused = true)]
async fn fixed_entropy_native_tls_h2_export_preserves_bytes_and_schedule() {
    paired_native_wire_cases().await;
}
