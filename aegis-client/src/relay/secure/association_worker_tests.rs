/// The web-response outer streams one test flow opened and fully dropped.
#[derive(Clone, Default)]
struct SlowWebStreams {
    created: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

impl SlowWebStreams {
    fn created(&self) -> usize {
        self.created.load(Ordering::SeqCst)
    }

    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }
}

/// The connector `outer_web_response` dials bootstrap and ingress with.
/// Inside a flow scoped with [`SLOW_WEB_STREAMS`] every outer stream drops
/// slowly; everywhere else it is the plain enrolled connector.
pub(super) fn web_connector(connector: OuterConnector) -> aegis_web_carrier::Connector {
    match SLOW_WEB_STREAMS.try_with(Clone::clone) {
        Ok(streams) => {
            let profile = connector.browser_profile();
            aegis_web_carrier::Connector::new_with_profile(
                SlowWebTls {
                    tls: connector,
                    streams,
                },
                profile,
            )
        }
        Err(_) => connector.into(),
    }
}

struct SlowWebTls {
    tls: OuterConnector,
    streams: SlowWebStreams,
}

impl aegis_web_carrier::OuterTls for SlowWebTls {
    fn connect(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        tcp: TcpStream,
    ) -> aegis_web_carrier::OuterConnect<'_> {
        Box::pin(async move {
            let (io, alpn) = aegis_web_carrier::OuterTls::connect(&self.tls, name, tcp).await?;
            self.streams.created.fetch_add(1, Ordering::SeqCst);
            let slow = SlowWebStream {
                io: Some(io),
                dropped: self.streams.dropped.clone(),
            };
            Ok((Box::new(slow) as aegis_web_carrier::OuterStream, alpn))
        })
    }
}

struct SlowWebStream {
    io: Option<aegis_web_carrier::OuterStream>,
    dropped: Arc<AtomicUsize>,
}

impl Drop for SlowWebStream {
    fn drop(&mut self) {
        std::thread::sleep(SLOW_WEB_DROP);
        drop(self.io.take());
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

impl SlowWebStream {
    fn io(&mut self) -> Pin<&mut aegis_web_carrier::OuterStream> {
        Pin::new(self.io.as_mut().expect("stream is open"))
    }
}

impl AsyncRead for SlowWebStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.io().poll_read(cx, buf)
    }
}

impl AsyncWrite for SlowWebStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.io().poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.io().poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.io().poll_shutdown(cx)
    }
}

/// Walks the client's TLS records across reads. Under TLS 1.3 its first
/// application-data record is its Finished; the second starts its HTTP/2
/// bytes: preface, SETTINGS and the connection's first POST.
#[derive(Default)]
struct ClientRecords {
    header: Vec<u8>,
    body_left: usize,
    application_data: usize,
}

impl ClientRecords {
    /// Where in `chunk` the client's HTTP/2 bytes begin, once.
    fn http2_start(&mut self, chunk: &[u8]) -> Option<usize> {
        let mut at = 0;
        while at < chunk.len() {
            if self.body_left > 0 {
                let skip = self.body_left.min(chunk.len() - at);
                self.body_left -= skip;
                at += skip;
                continue;
            }
            let start = at;
            let take = (5 - self.header.len()).min(chunk.len() - at);
            self.header.extend_from_slice(&chunk[at..at + take]);
            at += take;
            if self.header.len() < 5 {
                break;
            }
            let kind = self.header[0];
            self.body_left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            self.header.clear();
            if kind == 23 {
                self.application_data += 1;
                if self.application_data == 2 {
                    return Some(start);
                }
            }
        }
        None
    }
}

/// A TCP relay in front of a loopback web-response endpoint. It forwards both
/// ways until the client starts its HTTP/2 bytes, whose first POST is the
/// bootstrap request or the ingress OPEN. It reports that POST, then either
/// forwards nothing more in either direction, so the POST is never answered,
/// or (`reset`) closes both sides, so the POST fails.
fn first_post_relay(
    listener: TcpListener,
    upstream: std::net::SocketAddr,
    reset: Arc<AtomicBool>,
) -> tokio::sync::mpsc::UnboundedReceiver<()> {
    let (posted, seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let posted = posted.clone();
            let reset = reset.clone();
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(upstream).await else {
                    return;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let held = Arc::new(AtomicBool::new(false));
                let answers_held = held.clone();
                let answers = async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let n = match server_read.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if answers_held.load(Ordering::SeqCst) {
                            continue;
                        }
                        if client_write.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                };
                let requests = async move {
                    let mut records = ClientRecords::default();
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let n = match client_read.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if held.load(Ordering::SeqCst) {
                            continue;
                        }
                        let forward = match records.http2_start(&buf[..n]) {
                            Some(start) => {
                                held.store(true, Ordering::SeqCst);
                                start
                            }
                            None => n,
                        };
                        if server_write.write_all(&buf[..forward]).await.is_err() {
                            return;
                        }
                        if held.load(Ordering::SeqCst) {
                            let _ = posted.send(());
                            if reset.load(Ordering::SeqCst) {
                                return;
                            }
                        }
                    }
                };
                // Either side ending (or a reset) drops all four halves.
                tokio::select! {
                    _ = answers => {}
                    _ = requests => {}
                }
            });
        }
    });
    seen
}

/// Relay settings for the signed web-response carrier of `fixture`.
fn web_response_relay(
    fixture: &crate::carrier::local_auth_tests::IdentityFixture,
    bootstrap: std::net::SocketAddr,
) -> aegis_core::RelaySettings {
    let mut relay = aegis_core::RelaySettings {
        server: bootstrap.to_string(),
        server_name: "site.test".into(),
        ..Default::default()
    };
    relay.auth_token.clear();
    relay.ca_cert = Some(fixture.outer_ca.clone());
    relay.tls_backend = ENROLLED_BACKEND;
    relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
    relay.udp_transport_priority = Some(vec![TunnelTransportFamily::GrpcDatagram]);
    relay.inner_tls = Some(fixture.client.clone());
    relay.web_response = Some(aegis_core::web_response_profile::WebResponseSettings {
        tcp_rotation: Default::default(),
        authority: "site.test".into(),
        descriptor_path: "/private/descriptor".into(),
        allowed_ingress_ips: vec!["127.0.0.1".parse().unwrap()],
        credential_file: fixture.admission_file.clone(),
    });
    relay
}

/// The authenticated browser capability of a signed finite fetch route: its
/// endpoint projection hands `outer_web_response` this one template. The
/// signed-snapshot admission itself (`BrowserProfileSession`) is covered in
/// `browser_profile_admission`; these tests own only attempt custody.
#[derive(Debug)]
struct SignedFetchRoute(aegis_core::fetch_post::FetchPostContract);

impl aegis_core::config_types::BrowserProfileAttemptAdmission for SignedFetchRoute {
    fn fetch_post_contract(
        &self,
        _relay: &aegis_core::RelaySettings,
    ) -> Result<Option<aegis_core::fetch_post::FetchPostContract>, &'static str> {
        Ok(Some(self.0.clone()))
    }

    fn check_attempt(
        &self,
        _relay: &aegis_core::RelaySettings,
        _family: TunnelTransportFamily,
    ) -> Result<(), &'static str> {
        Ok(())
    }
}

/// A synthetic finite fetch template of the active Chrome profile for this
/// platform: the client presents it and the dual carrier server admits it.
fn fetch_contract() -> aegis_core::fetch_post::FetchPostContract {
    use aegis_core::fetch_post::{FetchPostContract, FETCH_HEADER_NAMES};
    let profile = aegis_chrome_profile::chrome_stable();
    let (platform, ua) = if cfg!(target_os = "macos") {
        ("\"macOS\"", profile.user_agent.macos.as_str())
    } else if cfg!(target_os = "windows") {
        ("\"Windows\"", profile.user_agent.windows.as_str())
    } else {
        ("\"Linux\"", profile.user_agent.linux.as_str())
    };
    let values = [
        platform,
        ua,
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
    let contract = FetchPostContract {
        version: 1,
        browser_profile_id: aegis_chrome_profile::active_browser_profile_id().into(),
        measurement_sha256: "a".repeat(64),
        headers: FETCH_HEADER_NAMES
            .iter()
            .zip(values)
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
    };
    contract.validate().unwrap();
    contract
}

/// The web-response routes every finding-47 association test runs: the
/// legacy header-key POST and a signed finite fetch POST route, whose
/// discover and connect must count in the same attempt tasks from the first
/// dial. A browser selection needs the Chrome outer stack, so a build
/// without it has the legacy route only.
fn web_routes() -> Vec<Option<aegis_core::fetch_post::FetchPostContract>> {
    let mut routes = vec![None];
    if aegis_client::prepared_outer_tls::chrome_outer_tls_compiled_in() {
        routes.push(Some(fetch_contract()));
    }
    routes
}

fn route_name(fetch: &Option<aegis_core::fetch_post::FetchPostContract>) -> &'static str {
    if fetch.is_some() {
        "fetch"
    } else {
        "legacy"
    }
}

/// [`web_response_relay`] on `fetch`'s route: a signed fetch route carries
/// its browser selection and the capability that hands over the template.
fn web_response_relay_on(
    fixture: &crate::carrier::local_auth_tests::IdentityFixture,
    bootstrap: std::net::SocketAddr,
    fetch: &Option<aegis_core::fetch_post::FetchPostContract>,
) -> aegis_core::RelaySettings {
    let mut relay = web_response_relay(fixture, bootstrap);
    if let Some(contract) = fetch {
        relay.browser_profile_id = Some(contract.browser_profile_id.clone());
        relay.browser_profile_runtime = Some(Arc::new(SignedFetchRoute(contract.clone())));
    }
    relay
}

/// The dual carrier harness of `fetch`'s route at `ingress` (None: its own
/// bootstrap address).
async fn web_response_harness(
    fixture: &crate::carrier::local_auth_tests::IdentityFixture,
    ingress: Option<std::net::SocketAddr>,
    fetch: &Option<aegis_core::fetch_post::FetchPostContract>,
) -> crate::carrier::local_auth_tests::Harness {
    crate::carrier::local_auth_tests::Harness::new_at_ingress_with_fetch(
        fixture,
        5000,
        "127.0.0.1".parse().unwrap(),
        None,
        ingress,
        fetch.iter().cloned().collect(),
    )
    .await
    .unwrap()
}

/// One UDP ASSOCIATE target flow over the real web-response carrier, inside
/// its own association scope, with slowly dropping outer streams.
struct WebResponseFlow {
    workers: Arc<super::super::association_workers::AssociationWorkers>,
    streams: SlowWebStreams,
    flow: tokio::task::JoinHandle<anyhow::Result<()>>,
    /// Dropping it ends the flow's uplink.
    up: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    down: tokio::sync::mpsc::Receiver<crate::socks5::UdpPacket>,
}

impl WebResponseFlow {
    fn start(relay: &aegis_core::RelaySettings, target: std::net::SocketAddr) -> Self {
        let workers = Arc::new(super::super::association_workers::AssociationWorkers::default());
        let streams = SlowWebStreams::default();
        let (up, mut up_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        let (down_tx, down) = tokio::sync::mpsc::channel::<crate::socks5::UdpPacket>(4);
        let target = crate::socks5::ConnectTarget {
            host: target.ip().to_string(),
            port: target.port(),
        };
        let relay = relay.clone();
        let flow = tokio::spawn(workers.scope(SLOW_WEB_STREAMS.scope(
            streams.clone(),
            async move {
                super::udp_flow_with_endpoint(
                    &relay,
                    &target,
                    &mut up_rx,
                    &down_tx,
                    None,
                    None,
                    Some(aegis_core::carrier_program::CarrierChannel::WebResponse),
                )
                .await
            },
        )));
        Self {
            workers,
            streams,
            flow,
            up: Some(up),
            down,
        }
    }

    /// Join the association and check that every web-response attempt task,
    /// and so every outer stream an HTTP/2 worker held, ended before the
    /// join returned.
    async fn assert_joined(self, sessions: usize, streams: usize, case: &str) {
        let report = self
            .workers
            .join(
                std::time::Duration::from_secs(2),
                std::time::Duration::from_millis(250),
            )
            .await;
        let created = self.streams.created();
        let dropped = self.streams.dropped();
        let observed = self.workers.observed();
        assert_eq!(
            observed.sessions.len(),
            sessions,
            "{case}: web-response attempts handed to the association"
        );
        let live: Vec<usize> = observed.sessions.iter().map(|tasks| tasks.live()).collect();
        assert!(
            live.iter().all(|&tasks| tasks == 0),
            "{case}: HTTP/2 driver, pump or flight alive after the association join: {live:?}"
        );
        assert_eq!(report.unfinished + report.detached, 0, "{case}: {report:?}");
        assert_eq!(created, streams, "{case}: outer connections opened");
        assert_eq!(
            dropped, created,
            "{case}: the association joined while an HTTP/2 worker still held its outer stream"
        );
    }
}

/// Finding 47 (review P2): a UDP ASSOCIATE target flow over the real
/// web-response carrier hands its whole attempt (bootstrap and ingress HTTP/2
/// drivers, pump and request flights) to the association, which joins it
/// before shutdown, both when the flow is aborted (retire or control close)
/// and when it completes. Each outer stream drops slowly after its driver
/// was aborted; the join still waits for both of them. Legacy and signed
/// finite fetch routes alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn association_joins_web_response_session_tasks_on_abort_and_completion() {
    for fetch in web_routes() {
        association_joins_web_response_session_tasks_on(fetch).await;
    }
}

async fn association_joins_web_response_session_tasks_on(
    fetch: Option<aegis_core::fetch_post::FetchPostContract>,
) {
    use crate::carrier::local_auth_tests::IdentityFixture;
    let route = route_name(&fetch);
    let fixture = IdentityFixture::new().unwrap();
    let mut harness = web_response_harness(&fixture, None, &fetch).await;
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });
    let relay = web_response_relay_on(&fixture, harness.bootstrap(), &fetch);
    for step in ["abort", "complete"] {
        let case = format!("{route} {step}");
        let mut flow = WebResponseFlow::start(&relay, echo_addr);
        let up = flow.up.as_ref().unwrap();
        up.send(b"association-web".to_vec()).await.unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(10), flow.down.recv())
            .await
            .unwrap_or_else(|_| panic!("{case}: web-response echo timed out"))
            .unwrap();
        assert_eq!(reply.payload, b"association-web");
        if step == "abort" {
            flow.flow.abort();
            assert!((&mut flow.flow).await.unwrap_err().is_cancelled());
        } else {
            drop(flow.up.take());
            let ended = tokio::time::timeout(std::time::Duration::from_secs(10), &mut flow.flow)
                .await
                .unwrap_or_else(|_| panic!("{case}: flow did not end"));
            assert!(ended.is_ok(), "{case}: flow task failed");
        }
        // Bootstrap and ingress: one attempt, two outer connections.
        flow.assert_joined(1, 2, &case).await;
    }
    echo_task.abort();
    harness.finish().await.unwrap();
}

/// Finding 47 (review P2 of f52caadd): a web-response attempt that ends
/// before its stream opens still hands every HTTP/2 worker it created to the
/// association. The bootstrap POST or the ingress OPEN is held unanswered on
/// the wire; the flow is aborted, or the product's own connect timeout drops
/// the attempt; or the OPEN fails. Each outer stream drops slowly after its
/// driver was aborted, and the association join still waits for all of them.
/// A signed finite fetch route takes the same custody from its first dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn association_joins_web_response_attempts_that_end_before_they_open() {
    for fetch in web_routes() {
        association_joins_web_response_attempts_before_open_on(fetch).await;
    }
}

async fn association_joins_web_response_attempts_before_open_on(
    fetch: Option<aegis_core::fetch_post::FetchPostContract>,
) {
    use crate::carrier::local_auth_tests::IdentityFixture;
    let route = route_name(&fetch);
    let fixture = IdentityFixture::new().unwrap();
    // The descriptor sends the ingress to a relay that holds or fails OPEN.
    let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingress_address = ingress.local_addr().unwrap();
    let mut harness = web_response_harness(&fixture, Some(ingress_address), &fetch).await;
    let reset_open = Arc::new(AtomicBool::new(false));
    let mut opens = first_post_relay(ingress, harness.bootstrap(), reset_open.clone());
    // A second bootstrap address whose descriptor request is held.
    let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let held_address = held.local_addr().unwrap();
    let mut bootstraps =
        first_post_relay(held, harness.bootstrap(), Arc::new(AtomicBool::new(false)));
    // Never reached: no attempt here opens a stream.
    let target: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let wait = std::time::Duration::from_secs(10);

    for step in [
        "bootstrap held, flow aborted",
        "bootstrap held, connect timeout",
    ] {
        let case = format!("{route} {step}");
        let mut relay = web_response_relay_on(&fixture, held_address, &fetch);
        relay.connect_timeout_ms = if step.ends_with("timeout") {
            1_500
        } else {
            20_000
        };
        let mut flow = WebResponseFlow::start(&relay, target);
        tokio::time::timeout(wait, bootstraps.recv())
            .await
            .unwrap_or_else(|_| panic!("{case}: the bootstrap POST was not sent"))
            .unwrap();
        if step.ends_with("aborted") {
            flow.flow.abort();
            assert!((&mut flow.flow).await.unwrap_err().is_cancelled(), "{case}");
        } else {
            let ended = tokio::time::timeout(wait, &mut flow.flow)
                .await
                .unwrap_or_else(|_| panic!("{case}: the attempt did not time out"))
                .unwrap();
            assert!(ended.is_err(), "{case}: a held bootstrap opened a flow");
        }
        flow.assert_joined(1, 1, &case).await;
    }

    let relay = web_response_relay_on(&fixture, harness.bootstrap(), &fetch);
    let mut flow = WebResponseFlow::start(&relay, target);
    tokio::time::timeout(wait, opens.recv())
        .await
        .unwrap_or_else(|_| panic!("{route} OPEN held: the OPEN was not sent"))
        .unwrap();
    flow.flow.abort();
    assert!((&mut flow.flow).await.unwrap_err().is_cancelled());
    flow.assert_joined(1, 2, &format!("{route} OPEN held, flow aborted"))
        .await;

    reset_open.store(true, Ordering::SeqCst);
    let mut flow = WebResponseFlow::start(&relay, target);
    tokio::time::timeout(wait, opens.recv())
        .await
        .unwrap_or_else(|_| panic!("{route} OPEN failed: the OPEN was not sent"))
        .unwrap();
    let ended = tokio::time::timeout(wait, &mut flow.flow)
        .await
        .unwrap_or_else(|_| panic!("{route} OPEN failed: the attempt did not end"))
        .unwrap();
    assert!(
        ended.is_err(),
        "{route} OPEN failed: a failed OPEN opened a flow"
    );
    flow.assert_joined(1, 2, &format!("{route} OPEN failed"))
        .await;

    harness.finish().await.unwrap();
}

/// Finding 47 (review P2): the dedicated endpoint of a real enrolled QUIC
/// carrier stays in the session's custody and reaches the association even
/// though its guard also lives in a separately spawned connection driver. It
/// is accounted (idle or still draining), never lost, on abort and on
/// completion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn association_accounts_enrolled_quic_endpoint_on_abort_and_completion() {
    use super::super::association_workers::AssociationWorkers;
    use crate::carrier::local_auth_tests::{toml_path, IdentityFixture, Tasks};
    use aegis_core::carrier_program::{CarrierChannel, CarrierProgramSettings, CarrierRoute};
    use aegis_core::RelayEndpointSettings;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::with_timeouts(20_000, 60_000).unwrap();
    let mut targets = Tasks::default();
    let config = format!(
        "listen = '127.0.0.1:0'\ncert = {}\nkey = {}\nfallback = 'close'\n[limits]\nread_timeout_ms = 20000\nwrite_timeout_ms = 20000\nshutdown_grace_ms = 2000\n[target_policy]\nprofile = 'full_vpn_egress'\nallow_local_network = true\n[rate_limit]\nenabled = false\n[transport]\nsecure_quic_authority = 'device.aegis.invalid:443'\n[transport.inner_tls]\ncert = {}\nkey = {}\nclient_ca = {}\nallowed_client_sha256 = ['{}']\nhandshake_timeout_ms = 20000\nidle_timeout_ms = 60000\n",
        toml_path(&fixture.outer_ca),
        toml_path(&fixture.outer_key),
        toml_path(&fixture.directory.path().join("inner.test.pem")),
        toml_path(&fixture.directory.path().join("inner.test.key")),
        toml_path(&fixture.directory.path().join("inner-ca.pem")),
        fixture.client_digest,
    );
    let mut cfg: aegis_server::config::ServerConfig = toml::from_str(&config).unwrap();
    cfg.auth_token.clear();
    cfg.validate_auth_tokens().unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    cfg.transport.quic_listen = Some(address.to_string());
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(aegis_server::run_server_with_udp_socket_and_shutdown(
        cfg,
        socket,
        ready_tx,
        async move {
            let _ = stop_rx.await;
        },
    ));
    tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx)
        .await
        .unwrap()
        .unwrap();
    let mut relay = aegis_core::RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "site.test".into(),
        connect_timeout_ms: 20_000,
        ..Default::default()
    };
    relay.auth_token.clear();
    relay.ca_cert = Some(fixture.outer_ca.clone());
    relay.tls_backend = ENROLLED_BACKEND;
    relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
    relay.udp_transport_priority = Some(Vec::new());
    relay.inner_tls = Some(fixture.client.clone());
    relay.endpoints = vec![
        RelayEndpointSettings {
            server: relay.server.clone(),
            server_name: relay.server_name.clone(),
            masque_server: None,
            masque_server_name: None,
        },
        RelayEndpointSettings {
            server: address.to_string(),
            server_name: "site.test".into(),
            masque_server: None,
            masque_server_name: None,
        },
    ];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    let selected = aegis_client::relay_endpoint_policy::effective_relay_endpoints(&relay);
    let quic =
        aegis_client::relay_endpoint_policy::relay_settings_for_endpoint(&relay, &selected[1]);
    let channel = selected[1].channel;
    assert_eq!(channel, Some(CarrierChannel::MasqueQuic));
    for case in ["abort", "complete"] {
        let (target, _opens) = fixture.target(&mut targets).await.unwrap();
        let workers = Arc::new(AssociationWorkers::default());
        let (echoed_tx, echoed_rx) = tokio::sync::oneshot::channel::<()>();
        let session_settings = quic.clone();
        let hold = case == "abort";
        let session = tokio::spawn(workers.scope(async move {
            let (mut stream, driver) = super::open_with_endpoint(
                &session_settings,
                target.ip().to_string(),
                target.port(),
                aegis_core::secure_channel::Transport::Tcp,
                None,
                channel,
            )
            .await
            .expect("enrolled QUIC open");
            stream.write_all(b"local-auth-uplink").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"local-auth-downlink");
            let _ = echoed_tx.send(());
            if hold {
                // Retire/close: the connection is still open when aborted.
                let _kept = (stream, driver);
                std::future::pending::<()>().await;
            }
        }));
        tokio::time::timeout(std::time::Duration::from_secs(20), echoed_rx)
            .await
            .unwrap_or_else(|_| panic!("{case}: enrolled QUIC echo timed out"))
            .unwrap();
        if hold {
            session.abort();
            assert!(session.await.unwrap_err().is_cancelled());
        } else {
            tokio::time::timeout(std::time::Duration::from_secs(10), session)
                .await
                .unwrap_or_else(|_| panic!("{case}: session did not end"))
                .unwrap();
        }
        let report = workers
            .join(
                std::time::Duration::from_secs(2),
                std::time::Duration::from_millis(250),
            )
            .await;
        let observed = workers.observed();
        assert!(
            !observed.endpoints.is_empty(),
            "{case}: the enrolled QUIC endpoint was not handed to the association"
        );
        let still_open = observed
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.open_connections() != 0)
            .count();
        assert!(
            still_open <= report.draining,
            "{case}: an open endpoint was neither joined nor reported draining: {report:?}"
        );
        assert_eq!(report.unfinished + report.detached, 0, "{case}: {report:?}");
    }
    let _ = stop_tx.send(());
    let _ = server.await;
}
