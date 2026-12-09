//! Real TCP/TLS/H2 byte-cut fixture. RED control and rotation use the same path.
use aegis_web_carrier::{
    Cancellation, Client, ClientSettings, Credential, FetchPostContract, Limits, Server,
    ServerSettings, SessionTasks, TcpRotationSettings,
};
use std::{
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::{timeout, Instant},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const DEADLINE: Duration = Duration::from_secs(30);
const CUT: usize = 16384;

#[derive(Default)]
struct Wire {
    directions: Mutex<Vec<Arc<[AtomicUsize; 3]>>>,
    cuts: AtomicUsize,
}

async fn forward<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut read: R,
    mut write: W,
    counts: Arc<[AtomicUsize; 3]>,
    direction: usize,
    cut: usize,
    wire: Arc<Wire>,
) -> io::Result<()> {
    let mut buffer = [0; 4096];
    loop {
        let count = read.read(&mut buffer).await?;
        if count == 0 {
            return write.shutdown().await;
        }
        // Reserve the cut across both forwarding tasks atomically.
        let used = counts[2].fetch_add(count, Ordering::SeqCst);
        let allowed = count.min(cut.saturating_sub(used));
        write.write_all(&buffer[..allowed]).await?;
        counts[direction].fetch_add(allowed, Ordering::SeqCst);
        if allowed < count || used + allowed == cut {
            wire.cuts.fetch_add(1, Ordering::SeqCst);
            return Err(io::Error::from(io::ErrorKind::ConnectionReset));
        }
    }
}

async fn proxy(
    listener: TcpListener,
    upstream: std::net::SocketAddr,
    cut: usize,
    wire: Arc<Wire>,
    stop: Cancellation,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {},
            accepted = listener.accept() => {
                let (client, _) = accepted.unwrap();
                let wire = wire.clone();
                connections.spawn(async move {
                    let server = TcpStream::connect(upstream).await.unwrap();
                    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)]);
                    wire.directions.lock().unwrap().push(counts.clone());
                    let (cr, cw) = client.into_split();
                    let (sr, sw) = server.into_split();
                    // A cut closes both directions of this physical TCP path.
                    tokio::select! {
                        _ = forward(cr, sw, counts.clone(), 0, cut, wire.clone()) => {},
                        _ = forward(sr, cw, counts, 1, cut, wire) => {},
                    }
                });
            }
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

fn tls() -> (TlsAcceptor, TlsConnector) {
    tls_padded(0)
}

fn tls_padded(padding: usize) -> (TlsAcceptor, TlsConnector) {
    tls_padded_until(padding, usize::MAX)
}

#[derive(Debug)]
struct FlightCertificates {
    padded: Arc<rustls::sign::CertifiedKey>,
    short: Arc<rustls::sign::CertifiedKey>,
    remaining: AtomicUsize,
}

impl rustls::server::ResolvesServerCert for FlightCertificates {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let padded = self
            .remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        Some(if padded {
            self.padded.clone()
        } else {
            self.short.clone()
        })
    }
}

fn tls_padded_until(padding: usize, flights: usize) -> (TlsAcceptor, TlsConnector) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["rotation.test".into()]).unwrap();
    if padding != 0 {
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55555, 1],
                vec![0; padding],
            ));
    }
    let cert = params.self_signed(&key_pair).unwrap().der().clone();
    let short = rcgen::generate_simple_self_signed(vec!["rotation.test".into()]).unwrap();
    let short_cert = short.cert.der().clone();
    let short_key = rustls::pki_types::PrivatePkcs8KeyDer::from(short.key_pair.serialize_der());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    roots.add(short_cert.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FlightCertificates {
            padded: Arc::new(rustls::sign::CertifiedKey::new(
                vec![cert],
                provider.key_provider.load_private_key(key.into()).unwrap(),
            )),
            short: Arc::new(rustls::sign::CertifiedKey::new(
                vec![short_cert],
                provider
                    .key_provider
                    .load_private_key(short_key.into())
                    .unwrap(),
            )),
            remaining: AtomicUsize::new(flights),
        }));
    server.alpn_protocols = vec![b"h2".to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    client.resumption = rustls::client::Resumption::disabled();
    (
        TlsAcceptor::from(Arc::new(server)),
        TlsConnector::from(Arc::new(client)),
    )
}

fn template() -> FetchPostContract {
    use aegis_core::fetch_post::FETCH_HEADER_NAMES;
    let profile = aegis_chrome_profile::chrome_stable();
    let (platform, ua) = if cfg!(target_os = "macos") {
        ("\"macOS\"", &profile.user_agent.macos)
    } else if cfg!(windows) {
        ("\"Windows\"", &profile.user_agent.windows)
    } else {
        ("\"Linux\"", &profile.user_agent.linux)
    };
    let values = [
        platform,
        ua.as_str(),
        "\"Chromium\";v=\"157\"",
        "text/plain",
        "?0",
        "*/*",
        "null",
        "cross-site",
        "cors",
        "empty",
        "gzip, deflate, br, zstd",
        "en-US,en;q=0.9",
        "u=1, i",
    ];
    FetchPostContract {
        version: 1,
        browser_profile_id: aegis_chrome_profile::active_browser_profile_id().into(),
        measurement_sha256: "a".repeat(64),
        headers: FETCH_HEADER_NAMES
            .iter()
            .zip(values)
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect(),
    }
}

struct Fixture {
    server: Arc<Server>,
    accepted: tokio::sync::mpsc::Receiver<aegis_web_carrier::AcceptedSession>,
    settings: ClientSettings,
    key: Credential,
    connector: TlsConnector,
    limits: Limits,
    address: std::net::SocketAddr,
    stop: Cancellation,
    wire: Arc<Wire>,
    tasks: Vec<JoinHandle<()>>,
    fetch: Option<FetchPostContract>,
}

impl Fixture {
    async fn new(rotation: bool, fetch: bool, cut: usize) -> Self {
        Self::with_limits(rotation, fetch, cut, Limits::default()).await
    }

    async fn with_limits(rotation: bool, fetch: bool, cut: usize, base: Limits) -> Self {
        Self::with_padding(rotation, fetch, cut, base, 0).await
    }

    async fn with_padding(
        rotation: bool,
        fetch: bool,
        cut: usize,
        base: Limits,
        padding: usize,
    ) -> Self {
        Self::with_tls(rotation, fetch, cut, base, tls_padded(padding)).await
    }

    async fn with_tls(
        rotation: bool,
        fetch: bool,
        cut: usize,
        base: Limits,
        tls: (TlsAcceptor, TlsConnector),
    ) -> Self {
        let (acceptor, connector) = tls;
        let limits = Limits {
            tcp_rotation: TcpRotationSettings {
                enabled: rotation,
                ..base.tcp_rotation.clone()
            },
            request_timeout: Duration::from_secs(2),
            ..base
        };
        let settings = ClientSettings {
            authority: "rotation.test".into(),
            descriptor_path: "/private/descriptor".into(),
            credential_file: if cfg!(windows) {
                "C:/fixture/private/key"
            } else {
                "/fixture/private/key"
            }
            .into(),
        };
        let key = Credential::from_private_bytes(zeroize::Zeroizing::new(vec![b'a'; 64])).unwrap();
        let fetch = fetch.then(template);
        let server = Server::new(
            ServerSettings {
                client: settings.clone(),
                site_html: "<title>Site</title>".into(),
                fetch_contracts: fetch.iter().cloned().collect(),
            },
            key.clone(),
            limits.clone(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = relay.local_addr().unwrap();
        let (sender, accepted) = tokio::sync::mpsc::channel(4);
        let stop = Cancellation::default();
        let serving = server
            .clone()
            .serve_at(listener, address, acceptor, sender, stop.clone());
        let wire = Arc::new(Wire::default());
        let tasks = vec![
            tokio::spawn(async move { serving.await.unwrap() }),
            tokio::spawn(proxy(relay, upstream, cut, wire.clone(), stop.clone())),
        ];
        Self {
            server,
            accepted,
            settings,
            key,
            connector,
            limits,
            address,
            stop,
            wire,
            tasks,
            fetch,
        }
    }

    async fn client(&self, tasks: &SessionTasks) -> io::Result<aegis_web_carrier::WebStream> {
        let descriptor = if let Some(contract) = &self.fetch {
            Client::discover_fetch_with_tasks(
                self.connector.clone(),
                self.address,
                &self.settings,
                &self.key,
                &self.limits,
                contract,
                tasks,
            )
            .await?
        } else {
            Client::discover_with_tasks(
                self.connector.clone(),
                self.address,
                &self.settings,
                &self.key,
                &self.limits,
                tasks,
            )
            .await?
        };
        if let Some(contract) = &self.fetch {
            Client::connect_fetch_with_tasks(
                self.connector.clone(),
                &self.settings,
                descriptor,
                self.key.clone(),
                self.limits.clone(),
                contract,
                tasks,
            )
            .await
        } else {
            Client::connect_with_tasks(
                self.connector.clone(),
                &self.settings,
                descriptor,
                self.key.clone(),
                self.limits.clone(),
                tasks,
            )
            .await
        }
    }

    async fn finish(self) {
        self.stop.cancel();
        for task in self.tasks {
            task.await.unwrap();
        }
        assert_eq!(self.server.stats().active_sessions, 0);
        assert_eq!(self.server.stats().active_connections, 0);
        assert_eq!(self.server.stats().active_requests, 0);
    }
}

fn payload(length: usize, seed: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 17 + seed) % 251) as u8)
        .collect()
}

async fn transfer(fixture: &mut Fixture, up: &[u8], down: &[u8]) -> io::Result<()> {
    let tasks = SessionTasks::default();
    let mut client = fixture.client(&tasks).await?;
    let (mut server, authentication) = fixture.accepted.recv().await.unwrap().into_parts();
    // This byte-carrier fixture has no target egress. Production still marks
    // this handle only after the existing device mTLS admission succeeds.
    authentication.mark_authenticated()?;
    let exchange = async {
        let (mut cr, mut cw) = tokio::io::split(&mut client);
        let (mut sr, mut sw) = tokio::io::split(&mut server);
        let (upload, download, sent_up, sent_down) = tokio::join!(
            async {
                let mut bytes = Vec::new();
                sr.read_to_end(&mut bytes).await?;
                Ok::<_, io::Error>(bytes)
            },
            async {
                let mut bytes = Vec::new();
                cr.read_to_end(&mut bytes).await?;
                Ok::<_, io::Error>(bytes)
            },
            async {
                cw.write_all(up).await?;
                cw.shutdown().await
            },
            async {
                sw.write_all(down).await?;
                sw.shutdown().await
            },
        );
        sent_up?;
        sent_down?;
        if upload? != up || download? != down {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transfer bytes differ",
            ));
        }
        Ok(())
    };
    let result = timeout(Duration::from_secs(8), exchange)
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut)));
    // Both application halves can finish before the pump's remaining polls.
    // Let successful flights end instead of cancelling a dial in progress.
    if result.is_ok() {
        timeout(DEADLINE, tasks.ended()).await.unwrap();
    }
    drop(client);
    drop(server);
    timeout(DEADLINE, tasks.ended()).await.unwrap();
    // A completed dial may still be queued in the proxy listener when its
    // client task ends. Observe every accept before comparing exact counts.
    timeout(DEADLINE, async {
        while fixture.wire.directions.lock().unwrap().len() < tasks.connections_opened() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        tasks.connections_opened(),
        fixture.wire.directions.lock().unwrap().len()
    );
    assert!(
        matches!(
            fixture.accepted.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ),
        "a replacement TCP connection must not open another application session"
    );
    result
}

#[tokio::test]
async fn byte_cut_red_control_then_green_rotation_legacy_and_fetch() {
    timeout(DEADLINE, async {
        let up = payload(71_329, 3);
        let down = payload(83_147, 9);
        for fetch in [false, true] {
            let mut red = Fixture::new(false, fetch, CUT).await;
            assert!(
                transfer(&mut red, &up, &down).await.is_err(),
                "unrotated stream must hit the cut"
            );
            assert!(red.wire.cuts.load(Ordering::SeqCst) > 0);
            red.finish().await;
            let mut green = Fixture::new(true, fetch, CUT).await;
            transfer(&mut green, &up, &down).await.unwrap();
            assert_eq!(green.wire.cuts.load(Ordering::SeqCst), 0);
            let wire = green.wire.clone();
            let limit = green.limits.tcp_rotation.byte_limit;
            let frame = green.limits.tcp_rotation.frame_bytes();
            green.finish().await;
            let connections = wire.directions.lock().unwrap();
            assert!(connections.len() >= up.len().div_ceil(frame));
            for connection in connections.iter() {
                let total =
                    connection[0].load(Ordering::SeqCst) + connection[1].load(Ordering::SeqCst);
                assert!(
                    total <= limit,
                    "both TCP directions share one budget: {total}"
                );
            }
            drop(connections);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rotation_handles_upload_only_download_only_and_non_aligned_ends() {
    timeout(DEADLINE, async {
        for (up, down) in [(0, 40_123), (41_029, 0), (1, 1)] {
            let mut fixture = Fixture::new(true, false, CUT).await;
            transfer(&mut fixture, &payload(up, 1), &payload(down, 2))
                .await
                .unwrap();
            assert_eq!(fixture.wire.cuts.load(Ordering::SeqCst), 0);
            fixture.finish().await;
        }
    })
    .await
    .unwrap();
}

/// Prints comparable loopback numbers; not an internet or mobile-network benchmark.
#[tokio::test]
async fn rotation_reports_connection_cost_against_uncut_baseline() {
    timeout(DEADLINE, async {
        let bytes = payload(65_539, 7);
        for enabled in [false, true] {
            let mut fixture = Fixture::new(enabled, false, usize::MAX).await;
            let start = Instant::now();
            transfer(&mut fixture, &bytes, &bytes).await.unwrap();
            let elapsed = start.elapsed();
            let connections = fixture.wire.directions.lock().unwrap().len();
            eprintln!(
                "rotation={enabled} application_bytes={} connections={connections} elapsed_us={}",
                bytes.len() * 2,
                elapsed.as_micros()
            );
            if !enabled {
                assert_eq!(connections, 2);
            }
            fixture.finish().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rotation_refuses_unprepared_servers_and_budget_disagreement_without_reopening() {
    timeout(DEADLINE, async {
        for server_enabled in [false, true] {
            let mut fixture = Fixture::new(server_enabled, false, CUT).await;
            fixture.limits.tcp_rotation.enabled = true;
            fixture.limits.tcp_rotation.byte_limit = 10 * 1024;
            let tasks = SessionTasks::default();
            assert!(fixture.client(&tasks).await.is_err());
            timeout(DEADLINE, tasks.ended()).await.unwrap();
            assert_eq!(tasks.connections_opened(), 2);
            assert!(fixture.accepted.try_recv().is_err());
            fixture.finish().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn one_inner_tls_session_survives_many_outer_connections() {
    timeout(DEADLINE, async {
        let mut fixture = Fixture::new(true, false, CUT).await;
        let tasks = SessionTasks::default();
        let carrier = fixture.client(&tasks).await.unwrap();
        let (application, authentication) = fixture.accepted.recv().await.unwrap().into_parts();
        let (acceptor, connector) = tls();
        let name = rustls::pki_types::ServerName::try_from("rotation.test").unwrap();
        let (server, client) = tokio::join!(
            acceptor.accept(application),
            connector.connect(name, carrier)
        );
        let mut server = server.unwrap();
        let mut client = client.unwrap();
        authentication.mark_authenticated().unwrap();
        let upload = payload(71_329, 15);
        let download = payload(93_147, 23);
        let serving = async {
            let mut received = vec![0; upload.len()];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, upload);
            server.write_all(&download).await.unwrap();
            server.flush().await.unwrap();
        };
        let using = async {
            client.write_all(&upload).await.unwrap();
            client.flush().await.unwrap();
            let mut received = vec![0; download.len()];
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received, download);
        };
        tokio::join!(serving, using);
        drop(client);
        drop(server);
        timeout(DEADLINE, tasks.ended()).await.unwrap();
        assert!(tasks.connections_opened() > 20);
        assert!(fixture.accepted.try_recv().is_err());
        assert_eq!(fixture.wire.cuts.load(Ordering::SeqCst), 0);
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reconnecting_cannot_extend_the_original_unauthenticated_deadline() {
    timeout(DEADLINE, async {
        let limits = Limits {
            unauthenticated_timeout: Duration::from_secs(1),
            ..Limits::default()
        };
        let mut fixture = Fixture::with_limits(true, false, CUT, limits).await;
        let tasks = SessionTasks::default();
        let client = fixture.client(&tasks).await.unwrap();
        let (application, authentication) = fixture.accepted.recv().await.unwrap().into_parts();
        // OPEN's connection has already retired; the logical session survives.
        assert_eq!(fixture.server.stats().active_sessions, 1);
        timeout(Duration::from_secs(3), async {
            while fixture.server.stats().active_sessions != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(authentication.mark_authenticated().is_err());
        drop(client);
        drop(application);
        timeout(DEADLINE, tasks.ended()).await.unwrap();
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[path = "tcp_rotation/regressions.rs"]
mod regressions;
