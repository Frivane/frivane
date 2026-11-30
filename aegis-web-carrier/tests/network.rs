//! Real loopback TCP + verified outer TLS + H2 requests, never a memory-only lab.
use aegis_web_carrier::{
    Cancellation, Client, ClientSettings, Credential, Descriptor, InMemorySessionLedger,
    LedgerFuture, Limits, Server, ServerSettings, SessionLedger, KEY_HEADER,
};
use bytes::{BufMut, Bytes, BytesMut};
use http::{Request, StatusCode};
use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Notify},
    task::JoinHandle,
    time::{timeout, Instant},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

const DEADLINE: Duration = Duration::from_secs(10);
fn credential() -> Credential {
    Credential::from_private_bytes(Zeroizing::new(vec![b'a'; 64])).unwrap()
}
fn configs() -> (TlsAcceptor, Arc<rustls::ClientConfig>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    (TlsAcceptor::from(Arc::new(server)), Arc::new(client))
}
struct Running {
    server: Arc<Server>,
    settings: ClientSettings,
    key: Credential,
    descriptor: Descriptor,
    connector: TlsConnector,
    trusted_config: Arc<rustls::ClientConfig>,
    acceptor: TlsAcceptor,
    accepted: mpsc::Receiver<aegis_web_carrier::AcceptedSession>,
    sender: mpsc::Sender<aegis_web_carrier::AcceptedSession>,
    stop: Cancellation,
    task: JoinHandle<io::Result<()>>,
    limits: Limits,
}
impl Running {
    async fn new(limits: Limits, html: String) -> Self {
        Self::with_ledger(limits, html, Arc::new(InMemorySessionLedger::default())).await
    }
    async fn with_ledger(limits: Limits, html: String, ledger: Arc<dyn SessionLedger>) -> Self {
        Self::with_contracts(limits, html, ledger, Vec::new()).await
    }
    async fn with_contracts(
        limits: Limits,
        html: String,
        ledger: Arc<dyn SessionLedger>,
        fetch_contracts: Vec<aegis_web_carrier::FetchPostContract>,
    ) -> Self {
        let (acceptor, trusted_config) = configs();
        let connector = TlsConnector::from(trusted_config.clone());
        let settings = ClientSettings {
            authority: "site.test".into(),
            descriptor_path: "/private/descriptor".into(),
            credential_file: PathBuf::from(if cfg!(windows) {
                "C:/fixture/private/key"
            } else {
                "/fixture/private/key"
            }),
        };
        let key = credential();
        let server = Server::with_ledger(
            ServerSettings {
                client: settings.clone(),
                site_html: html,
                fetch_contracts,
            },
            key.clone(),
            limits.clone(),
            ledger,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, accepted) = mpsc::channel(limits.max_sessions);
        let stop = Cancellation::default();
        let task = tokio::spawn(server.clone().serve(
            listener,
            acceptor.clone(),
            sender.clone(),
            stop.clone(),
        ));
        let descriptor = Client::discover(connector.clone(), address, &settings, &key, &limits)
            .await
            .unwrap();
        Self {
            server,
            settings,
            key,
            descriptor,
            connector,
            trusted_config,
            acceptor,
            accepted,
            sender,
            stop,
            task,
            limits,
        }
    }
    async fn client(&self) -> aegis_web_carrier::WebStream {
        Client::connect(
            self.connector.clone(),
            &self.settings,
            self.descriptor.clone(),
            self.key.clone(),
            self.limits.clone(),
        )
        .await
        .unwrap()
    }
    async fn finish(self) {
        self.stop.cancel();
        timeout(DEADLINE, self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(self.server.stats().active_sessions, 0);
        assert_eq!(self.server.stats().active_connections, 0);
        assert_eq!(self.server.stats().active_requests, 0);
    }
}

fn fetch_template() -> aegis_web_carrier::FetchPostContract {
    use aegis_core::fetch_post::{FetchPostContract, FETCH_HEADER_NAMES};
    let p = aegis_chrome_profile::chrome_stable();
    let (platform, ua) = if cfg!(target_os = "macos") {
        ("\"macOS\"", p.user_agent.macos.as_str())
    } else if cfg!(target_os = "windows") {
        ("\"Windows\"", p.user_agent.windows.as_str())
    } else {
        ("\"Linux\"", p.user_agent.linux.as_str())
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
    FetchPostContract {
        version: 1,
        browser_profile_id: aegis_chrome_profile::active_browser_profile_id().into(),
        measurement_sha256: "a".repeat(64),
        headers: FETCH_HEADER_NAMES
            .iter()
            .zip(values)
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

#[tokio::test]
async fn fetch_v1_discover_preserves_private_admission_and_legacy_compatibility() {
    let template = fetch_template();
    let r = Running::with_contracts(
        Limits::default(),
        "<title>Site</title>".into(),
        Arc::new(InMemorySessionLedger::default()),
        vec![template.clone()],
    )
    .await;
    let descriptor = Client::discover_fetch(
        r.connector.clone(),
        r.descriptor.ingress,
        &r.settings,
        &r.key,
        &r.limits,
        &template,
    )
    .await
    .unwrap();
    assert_eq!(descriptor.authority, r.settings.authority);
    let wrong = Credential::from_private_bytes(Zeroizing::new(vec![b'b'; 64])).unwrap();
    assert!(Client::discover_fetch(
        r.connector.clone(),
        r.descriptor.ingress,
        &r.settings,
        &wrong,
        &r.limits,
        &template
    )
    .await
    .is_err());
    assert_eq!(r.server.stats().active_sessions, 0);
    r.finish().await;
}

#[tokio::test]
async fn fetch_v1_old_server_and_unknown_version_do_not_downgrade() {
    let r = Running::new(Limits::default(), "<title>Site</title>".into()).await;
    let mut template = fetch_template();
    let error = Client::discover_fetch(
        r.connector.clone(),
        r.descriptor.ingress,
        &r.settings,
        &r.key,
        &r.limits,
        &template,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    template.version = 2;
    let error = Client::discover_fetch(
        r.connector.clone(),
        "127.0.0.1:9".parse().unwrap(),
        &r.settings,
        &r.key,
        &r.limits,
        &template,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(r.server.stats().active_sessions, 0);
    r.finish().await;
}

#[tokio::test]
async fn fetch_v1_finite_posts_preserve_duplex_bytes_and_owned_shutdown() {
    let template = fetch_template();
    let mut r = Running::with_contracts(
        Limits::default(),
        "<title>Site</title>".into(),
        Arc::new(InMemorySessionLedger::default()),
        vec![template.clone()],
    )
    .await;
    let mut client = Client::connect_fetch(
        r.connector.clone(),
        &r.settings,
        r.descriptor.clone(),
        r.key.clone(),
        r.limits.clone(),
        &template,
    )
    .await
    .unwrap();
    let (mut application, authentication) = r.accepted.recv().await.unwrap().into_parts();
    // Low-level carrier test only. The product still calls this handle only
    // after secure_channel's real device/registry authorization succeeds.
    authentication.mark_authenticated().unwrap();
    let payload = vec![0x41; 48 * 1024];
    let expected = payload.clone();
    let echo = tokio::spawn(async move {
        let mut input = vec![0; expected.len()];
        application.read_exact(&mut input).await.unwrap();
        assert_eq!(input, expected);
        application.write_all(&input).await.unwrap();
        application.shutdown().await.unwrap();
    });
    client.write_all(&payload).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(DEADLINE, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, payload);
    timeout(DEADLINE, echo).await.unwrap().unwrap();
    drop(client);
    r.finish().await;
}

#[tokio::test]
async fn fetch_v1_unverified_body_waiters_leave_legacy_request_capacity() {
    let template = fetch_template();
    let limits = Limits {
        max_requests: 4,
        ..Limits::default()
    };
    let r = Running::with_contracts(
        limits,
        "<title>Site</title>".into(),
        Arc::new(InMemorySessionLedger::default()),
        vec![template.clone()],
    )
    .await;
    let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 128 * 1024).await;
    let mut pending = Vec::new();
    for _ in 0..2 {
        raw.send = raw.send.clone().ready().await.unwrap();
        let request = template
            .request("site.test", &r.settings.descriptor_path, 68)
            .unwrap();
        let response = raw.send.send_request(request, false).unwrap();
        pending.push(response);
    }
    timeout(DEADLINE, async {
        while r.server.stats().active_requests != 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let descriptor = timeout(
        DEADLINE,
        Client::discover(
            r.connector.clone(),
            r.descriptor.ingress,
            &r.settings,
            &r.key,
            &r.limits,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(descriptor.authority, "site.test");
    assert_eq!(r.server.stats().active_sessions, 0);
    drop(pending);
    drop(raw);
    r.finish().await;
}

struct FetchRecorder {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    bytes: Arc<std::sync::Mutex<Vec<u8>>>,
}
impl AsyncRead for FetchRecorder {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tls).poll_read(cx, out)
    }
}
impl AsyncWrite for FetchRecorder {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        input: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        match std::pin::Pin::new(&mut this.tls).poll_write(cx, input) {
            std::task::Poll::Ready(Ok(n)) => {
                let mut bytes = this.bytes.lock().unwrap();
                if bytes.len().saturating_add(n) > 65536 {
                    return std::task::Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                bytes.extend_from_slice(&input[..n]);
                std::task::Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tls).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tls).poll_shutdown(cx)
    }
}
struct FetchRecordingTls(TlsConnector, Arc<std::sync::Mutex<Vec<u8>>>);
impl aegis_web_carrier::OuterTls for FetchRecordingTls {
    fn connect(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        tcp: TcpStream,
    ) -> aegis_web_carrier::OuterConnect<'_> {
        Box::pin(async move {
            let tls = self.0.connect(name, tcp).await?;
            let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            let stream = FetchRecorder {
                tls,
                bytes: self.1.clone(),
            };
            Ok((Box::new(stream) as aegis_web_carrier::OuterStream, alpn))
        })
    }
}

#[tokio::test]
async fn fetch_v1_real_h2_wire_prefix_is_exported_without_credential_body() {
    let template = fetch_template();
    let r = Running::with_contracts(
        Limits::default(),
        "<title>Site</title>".into(),
        Arc::new(InMemorySessionLedger::default()),
        vec![template.clone()],
    )
    .await;
    let bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let connector =
        aegis_web_carrier::Connector::new(FetchRecordingTls(r.connector.clone(), bytes.clone()));
    Client::discover_fetch(
        connector,
        r.descriptor.ingress,
        &r.settings,
        &r.key,
        &r.limits,
        &template,
    )
    .await
    .unwrap();
    let wire = bytes.lock().unwrap().clone();
    assert!(wire.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
    let mut at = 24;
    let end = loop {
        assert!(at + 9 <= wire.len());
        let size =
            ((wire[at] as usize) << 16) | ((wire[at + 1] as usize) << 8) | wire[at + 2] as usize;
        let kind = wire[at + 3];
        let flags = wire[at + 4];
        assert!(at + 9 + size <= wire.len());
        if kind == 1 {
            assert_eq!(flags & 0x24, 0x24);
            assert_eq!(&wire[at + 9..at + 13], &0x80000000u32.to_be_bytes());
            assert_eq!(wire[at + 13], 219);
            break at + 9 + size;
        }
        at += 9 + size;
    };
    // PUBLIC synthetic fixture HEADERS only, never the following DATA which
    // contains the private admission key. Python independently replays HPACK
    // and checks all 14 ordered names, pseudo order and priority from this log.
    let hex: String = wire[..end].iter().map(|b| format!("{b:02x}")).collect();
    println!(
        "FETCH_V1_WIRE {}",
        serde_json::json!({"schema":"fetch_test_wire_v1","platform":std::env::consts::OS,"wire_hex":hex})
    );
    r.finish().await;
}
struct Raw {
    send: h2::client::SendRequest<Bytes>,
    driver: JoinHandle<()>,
}
impl Drop for Raw {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl Raw {
    async fn new(connector: TlsConnector, address: SocketAddr, window: u32) -> Self {
        let tcp = TcpStream::connect(address).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("site.test").unwrap();
        let tls = connector.connect(name, tcp).await.unwrap();
        let mut builder = h2::client::Builder::new();
        builder.initial_window_size(window);
        let (send, connection) = builder.handshake::<_, Bytes>(tls).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Self { send, driver }
    }
    async fn request(&mut self, request: Request<()>, body: Bytes) -> (StatusCode, Bytes) {
        self.send = self.send.clone().ready().await.unwrap();
        let (response, mut send) = self.send.send_request(request, body.is_empty()).unwrap();
        if !body.is_empty() {
            send.send_data(body, true).unwrap();
        }
        let response = response.await.unwrap();
        let status = response.status();
        let mut receive = response.into_body();
        let mut body = BytesMut::new();
        while let Some(chunk) = receive.data().await {
            let chunk = chunk.unwrap();
            receive
                .flow_control()
                .release_capacity(chunk.len())
                .unwrap();
            body.extend_from_slice(&chunk);
        }
        (status, body.freeze())
    }
    async fn frame(
        &mut self,
        r: &Running,
        id: [u8; 32],
        sequence: u64,
        ack: u64,
        flags: u8,
        data: &[u8],
    ) -> (StatusCode, Bytes) {
        let request = Request::builder()
            .method("POST")
            .uri(format!("https://site.test{}", r.descriptor.path))
            .header("content-type", "application/octet-stream")
            .header(KEY_HEADER, r.key.header_value())
            .body(())
            .unwrap();
        self.request(request, frame(id, sequence, ack, flags, data))
            .await
    }
    async fn frame_may_reset(
        &mut self,
        r: &Running,
        id: [u8; 32],
        sequence: u64,
        ack: u64,
        flags: u8,
        data: &[u8],
    ) -> Result<(StatusCode, Bytes), io::Error> {
        let request = Request::builder()
            .method("POST")
            .uri(format!("https://site.test{}", r.descriptor.path))
            .header("content-type", "application/octet-stream")
            .header(KEY_HEADER, r.key.header_value())
            .body(())
            .unwrap();
        let body = frame(id, sequence, ack, flags, data);
        let broken = || io::Error::new(io::ErrorKind::BrokenPipe, "held poll reset");
        self.send = self.send.clone().ready().await.map_err(|_| broken())?;
        let (response, mut send) = self
            .send
            .send_request(request, body.is_empty())
            .map_err(|_| broken())?;
        if !body.is_empty() {
            send.send_data(body, true).map_err(|_| broken())?;
        }
        let response = response.await.map_err(|_| broken())?;
        let status = response.status();
        let mut receive = response.into_body();
        let mut collected = BytesMut::new();
        while let Some(chunk) = receive.data().await {
            let chunk = chunk.map_err(|_| broken())?;
            receive
                .flow_control()
                .release_capacity(chunk.len())
                .map_err(|_| broken())?;
            collected.extend_from_slice(&chunk);
        }
        Ok((status, collected.freeze()))
    }
}
fn frame(id: [u8; 32], sequence: u64, ack: u64, flags: u8, data: &[u8]) -> Bytes {
    let mut body = BytesMut::new();
    body.extend_from_slice(b"AWR1");
    body.extend_from_slice(&id);
    body.put_u64(sequence);
    body.put_u64(ack);
    body.put_u8(flags);
    body.extend_from_slice(data);
    body.freeze()
}
async fn until_empty(server: &Server) {
    timeout(Duration::from_secs(3), async {
        while server.stats().active_sessions != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ledger_capacity_reclaimed_after_each_closed_session() {
    timeout(DEADLINE, async {
        let limits = Limits {
            max_sessions: 1,
            unauthenticated_timeout: Duration::from_millis(100),
            ..Limits::default()
        };
        let ledger = Arc::new(InMemorySessionLedger::with_capacity(1).unwrap());
        let mut running = Running::with_ledger(limits, "<title>Site</title>".into(), ledger).await;
        for number in 1..=3 {
            let id = [number; 32];
            let raw = timeout(Duration::from_secs(2), async {
                loop {
                    let mut raw =
                        Raw::new(running.connector.clone(), running.descriptor.ingress, 65535)
                            .await;
                    let status = raw.frame(&running, id, 0, 0, 1, b"").await.0;
                    if status == StatusCode::OK {
                        break raw;
                    }
                    drop(raw);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            drop(running.accepted.recv().await.unwrap());
            drop(raw);
            until_empty(&running.server).await;
        }
        running.finish().await;
    })
    .await
    .unwrap();
}

// OPEN and application-drop happen between the corresponding client timestamps.
// A network round trip may cross expiration, so classify by these absolute bounds,
// never by an assumed number of requests that fit into the lifetime.
async fn poll_until_expiration(
    raw: &mut Raw,
    r: &Running,
    id: [u8; 32],
    earliest: Instant,
    latest: Instant,
) {
    for sequence in 1.. {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let sent_at = Instant::now();
        let status = raw.frame(r, id, sequence, sequence - 1, 0, b"").await.0;
        match status {
            StatusCode::OK => assert!(
                sent_at < latest,
                "poll admitted after the latest possible fixed expiration"
            ),
            StatusCode::NOT_FOUND => {
                assert!(
                    Instant::now() >= earliest,
                    "session rejected before the earliest possible fixed expiration"
                );
                return;
            }
            other => panic!("unexpected polling status: {other}"),
        }
    }
}

#[tokio::test]
async fn ordinary_h1_h2_site_and_exact_private_descriptor() {
    timeout(DEADLINE, async {
        let html = format!(
            "<!doctype html><title>Ordinary site</title>{}",
            "x".repeat(40_000)
        );
        let r = Running::new(Limits::default(), html.clone()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 1024).await;
        let root = Request::builder()
            .uri("https://site.test/")
            .body(())
            .unwrap();
        let (status, body) = raw.request(root, Bytes::new()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.as_ref() == html.as_bytes());
        let root = Request::builder()
            .method("HEAD")
            .uri("https://site.test/")
            .body(())
            .unwrap();
        assert!(raw.request(root, Bytes::new()).await.1.is_empty());
        for uri in [
            "https://site.test/private/descriptor",
            "https://site.test/anything",
            "https://other.test/",
        ] {
            let request = Request::builder().uri(uri).body(()).unwrap();
            let (status, body) = raw.request(request, Bytes::new()).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert!(body == Bytes::from_static(b"Not found\n"));
        }
        let request = Request::builder()
            .method("POST")
            .uri("https://site.test/private/descriptor")
            .header("content-type", "application/octet-stream")
            .header(KEY_HEADER, r.key.header_value())
            .header(KEY_HEADER, r.key.header_value())
            .body(())
            .unwrap();
        assert_eq!(
            raw.request(request, Bytes::new()).await.0,
            StatusCode::NOT_FOUND
        );
        let descriptor = Client::discover(
            r.connector.clone(),
            r.descriptor.ingress,
            &r.settings,
            &r.key,
            &r.limits,
        )
        .await
        .unwrap();
        assert_eq!(descriptor, r.descriptor);
        // Explicit H1 ALPN, verified certificate, actual public HTTP exchange.
        let mut h1_config = (*r.trusted_config).clone();
        h1_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let h1 = TlsConnector::from(Arc::new(h1_config));
        for (request, expected, head) in [
            ("GET / HTTP/1.1\r\nHost: site.test\r\n\r\n", 200, false),
            ("HEAD / HTTP/1.1\r\nHost: site.test\r\n\r\n", 200, true),
            (
                "GET /private/descriptor HTTP/1.1\r\nHost: site.test\r\n\r\n",
                404,
                false,
            ),
            (
                "GET / HTTP/1.1\r\nHost: site.test\r\nHost: site.test\r\n\r\n",
                404,
                false,
            ),
            (
                "GET / HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n\r\n",
                404,
                false,
            ),
        ] {
            let tcp = TcpStream::connect(r.descriptor.ingress).await.unwrap();
            let mut tls = h1
                .connect(
                    rustls::pki_types::ServerName::try_from("site.test").unwrap(),
                    tcp,
                )
                .await
                .unwrap();
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(b"http/1.1".as_slice())
            );
            tls.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await.unwrap();
            let response = String::from_utf8(response).unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {expected}")));
            let (_, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(
                body == if head {
                    ""
                } else if expected == 200 {
                    &html
                } else {
                    "Not found\n"
                }
            );
        }
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordered_deferred_duplex_large_payload_and_half_close() {
    timeout(DEADLINE, async {
        let mut r = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        let mut client = r.client().await;
        let accepted = r.accepted.recv().await.unwrap();
        assert!(accepted.peer_ip().is_loopback());
        let (mut server, authentication) = accepted.into_parts();
        authentication.mark_authenticated().unwrap();
        let payload: Vec<u8> = (0..100_123).map(|i| (i % 251) as u8).collect();
        let server_length = payload.len();
        let application = tokio::spawn(async move {
            let mut bytes = vec![0; server_length];
            server.read_exact(&mut bytes).await.unwrap();
            assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
            server.write_all(&bytes).await.unwrap();
            server.shutdown().await.unwrap();
        });
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert!(reply == payload);
        application.await.unwrap();
        client.cancel().await;
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordered_download_fin_keeps_upload_half_open() {
    timeout(DEADLINE, async {
        let mut r = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        let mut client = r.client().await;
        let (mut application, authentication) = r.accepted.recv().await.unwrap().into_parts();
        authentication.mark_authenticated().unwrap();
        assert_eq!(client.read(&mut []).await.unwrap(), 0);
        application.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        client
            .write_all(b"upload after download FIN")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        application.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"upload after download FIN");
        drop(application);
        client.cancel().await;
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn abrupt_carrier_stop_is_an_error_not_clean_eof() {
    timeout(DEADLINE, async {
        let mut r = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        let mut client = r.client().await;
        let (application, authentication) = r.accepted.recv().await.unwrap().into_parts();
        authentication.mark_authenticated().unwrap();
        // Keep the application alive without sending its ordered FIN. Stopping
        // the actual TLS/H2 listener must not masquerade as successful delivery.
        r.finish().await;
        let result = timeout(Duration::from_secs(2), client.read(&mut [0; 1]))
            .await
            .unwrap();
        assert!(
            result.is_err(),
            "abrupt carrier loss was exposed as {result:?}"
        );
        assert!(client.write_all(b"after carrier loss").await.is_err());
        drop(application);
        client.cancel().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exact_request_retry_is_idempotent_and_conflicting_sequence_rejected() {
    timeout(DEADLINE, async {
        // The smallest window: a sequence two ahead is outside it and is
        // refused at once instead of waiting for its turn.
        let mut r = Running::new(
            Limits {
                in_flight: 2,
                ..Limits::default()
            },
            "<title>Site</title>".into(),
        )
        .await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let id = [7; 32];
        assert_eq!(raw.frame(&r, id, 0, 0, 1, b"").await.0, StatusCode::OK);
        let (mut application, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        let (status, first) = raw.frame(&r, id, 1, 0, 0, b"once").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            first.len(),
            45,
            "current upload must not populate its own response"
        );
        let duplicate = raw.frame(&r, id, 1, 0, 0, b"once").await;
        assert_eq!(duplicate.0, StatusCode::OK);
        assert!(duplicate.1 == first);
        let mut input = [0; 4];
        application.read_exact(&mut input).await.unwrap();
        assert!(input == *b"once");
        assert!(
            timeout(Duration::from_millis(30), application.read(&mut [0; 1]))
                .await
                .is_err()
        );
        assert_eq!(
            raw.frame(&r, id, 1, 0, 0, b"conflict").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            raw.frame(&r, id, 4, 3, 0, b"").await.0,
            StatusCode::NOT_FOUND
        );
        application.write_all(b"prepared").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let response = raw.frame(&r, id, 2, 1, 0, b"").await;
        assert_eq!(response.0, StatusCode::OK);
        assert!(&response.1[45..] == b"prepared");
        // The same nonce on a new outer connection cannot resume/replay this session.
        let mut other = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        assert_eq!(
            other.frame(&r, id, 2, 1, 0, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            raw.frame(&r, id, 3, 2, 4, b"").await.0,
            StatusCode::NOT_FOUND
        );
        until_empty(&r.server).await;
        drop(raw);
        drop(other);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fixed_preauth_expiration_quota_and_drop_cancel() {
    timeout(DEADLINE, async {
        let limits = Limits {
            max_sessions: 1,
            unauthenticated_timeout: Duration::from_millis(300),
            ..Limits::default()
        };
        let mut r = Running::new(limits, "<title>Site</title>".into()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        assert_eq!(raw.frame(&r, [8; 32], 0, 0, 1, b"").await.0, StatusCode::OK);
        let accepted = r.accepted.recv().await.unwrap();
        assert_eq!(
            raw.frame(&r, [9; 32], 0, 0, 1, b"").await.0,
            StatusCode::NOT_FOUND
        );
        // One held empty poll cannot extend the unauthenticated deadline.
        // The connection drops the held request when that deadline fires.
        {
            let started = Instant::now();
            let poll = raw.frame_may_reset(&r, [8; 32], 1, 0, 0, b"");
            tokio::pin!(poll);
            let mut settled = false;
            while r.server.stats().active_sessions != 0 {
                tokio::select! {
                    result = &mut poll, if !settled => {
                        settled = true;
                        let _ = result;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "unauthenticated session outlived its deadline"
                );
            }
            assert!(
                started.elapsed() < Duration::from_millis(800),
                "held poll extended the deadline to {:?}",
                started.elapsed()
            );
        }
        let (stream, auth) = accepted.into_parts();
        assert!(auth.mark_authenticated().is_err());
        drop(stream);
        drop(raw);
        // A fresh descriptor/session is allowed after old quota is returned.
        r.descriptor = r.server.rotate_ingress(r.descriptor.ingress).unwrap();
        let client = r.client().await;
        let accepted = r.accepted.recv().await.unwrap();
        let (_stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        client.cancel().await;
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn actual_ingress_rotation_preserves_old_stream_and_denies_old_new_open() {
    timeout(DEADLINE, async {
        let mut r = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        let old_descriptor = r.descriptor.clone();
        let mut old = r.client().await;
        let (old_server, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        let echo = tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(old_server);
            tokio::io::copy(&mut read, &mut write).await.unwrap();
            write.shutdown().await.unwrap();
        });
        let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
        r.descriptor = r.server.rotate_ingress(next.local_addr().unwrap()).unwrap();
        let next_stop = Cancellation::default();
        let next_task = tokio::spawn(r.server.clone().serve(
            next,
            r.acceptor.clone(),
            r.sender.clone(),
            next_stop.clone(),
        ));
        old.write_all(b"survives rotation").await.unwrap();
        let mut reply = [0; 17];
        old.read_exact(&mut reply).await.unwrap();
        assert!(&reply == b"survives rotation");
        assert!(Client::connect(
            r.connector.clone(),
            &r.settings,
            old_descriptor,
            r.key.clone(),
            r.limits.clone()
        )
        .await
        .is_err());
        let published = Client::discover(
            r.connector.clone(),
            r.server.descriptor().unwrap().ingress,
            &r.settings,
            &r.key,
            &r.limits,
        )
        .await
        .unwrap();
        assert_eq!(published, r.descriptor);
        let mut new = r.client().await;
        let (mut server, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        let new_application = tokio::spawn(async move {
            let mut input = [0; 3];
            server.read_exact(&mut input).await.unwrap();
            server.write_all(&input).await.unwrap();
            server.shutdown().await.unwrap();
        });
        new.write_all(b"new").await.unwrap();
        let mut result = [0; 3];
        new.read_exact(&mut result).await.unwrap();
        assert!(&result == b"new");
        new_application.await.unwrap();
        new.cancel().await;
        old.shutdown().await.unwrap();
        let mut end = Vec::new();
        old.read_to_end(&mut end).await.unwrap();
        echo.await.unwrap();
        old.cancel().await;
        next_stop.cancel();
        next_task.await.unwrap().unwrap();
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

// A new function instance with the same admission key has no prior session
// state. This is the actual HTTPS/H2 path through two separately owned server
// instances; it intentionally documents the migration boundary before any
// serverless deployment is proposed.
#[tokio::test]
async fn independent_instance_restart_rejects_old_session_and_admits_fresh_open() {
    timeout(DEADLINE, async {
        let mut first = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        let old_id = [91; 32];
        let mut original = Raw::new(first.connector.clone(), first.descriptor.ingress, 65535).await;
        assert_eq!(
            original.frame(&first, old_id, 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let accepted = first.accepted.recv().await.unwrap();
        let (stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        let first_key = first.key.header_value();
        drop(stream);
        drop(original);
        first.finish().await;

        // The same synthetic admission secret is used after the restart; the
        // instance's session table and response path are new. A stale sequence
        // must never become a new application session.
        let mut restarted = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        assert!(first_key.as_bytes() == restarted.key.header_value().as_bytes());
        let mut next = Raw::new(
            restarted.connector.clone(),
            restarted.descriptor.ingress,
            65535,
        )
        .await;
        assert_eq!(
            next.frame(&restarted, old_id, 1, 0, 0, b"after restart")
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(restarted.server.stats().active_sessions, 0);
        assert_eq!(
            next.frame(&restarted, [92; 32], 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let accepted = restarted.accepted.recv().await.unwrap();
        let (stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        drop(stream);
        drop(next);
        restarted.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn independent_instance_replica_rejects_foreign_session_and_admits_fresh_open() {
    timeout(DEADLINE, async {
        let mut first = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        let mut second = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        assert!(first.key.header_value().as_bytes() == second.key.header_value().as_bytes());
        let old_id = [93; 32];
        let mut original = Raw::new(first.connector.clone(), first.descriptor.ingress, 65535).await;
        assert_eq!(
            original.frame(&first, old_id, 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let first_session = first.accepted.recv().await.unwrap();
        let (first_stream, first_auth) = first_session.into_parts();
        first_auth.mark_authenticated().unwrap();

        // Both instances use the same synthetic admission key. The second
        // listener must still refuse an in-flight session owned by the first.
        let mut routed = Raw::new(second.connector.clone(), second.descriptor.ingress, 65535).await;
        assert_eq!(
            routed.frame(&second, old_id, 1, 0, 0, b"misrouted").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(second.server.stats().active_sessions, 0);
        assert_eq!(
            routed.frame(&second, [94; 32], 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let second_session = second.accepted.recv().await.unwrap();
        let (second_stream, second_auth) = second_session.into_parts();
        second_auth.mark_authenticated().unwrap();
        drop(first_stream);
        drop(second_stream);
        drop(original);
        drop(routed);
        first.finish().await;
        second.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shared_ledger_fences_replayed_open_across_replica_and_restart() {
    timeout(DEADLINE, async {
        let ledger: Arc<dyn SessionLedger> = Arc::new(InMemorySessionLedger::default());
        let mut first = Running::with_ledger(
            Limits::default(),
            "<title>Site</title>".into(),
            ledger.clone(),
        )
        .await;
        let second = Running::with_ledger(
            Limits::default(),
            "<title>Site</title>".into(),
            ledger.clone(),
        )
        .await;
        let id = [161; 32];
        let mut original = Raw::new(first.connector.clone(), first.descriptor.ingress, 65535).await;
        assert_eq!(
            original.frame(&first, id, 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        assert_eq!(
            original.frame(&first, id, 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let accepted = first.accepted.recv().await.unwrap();
        let (stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        let (status, first_reply) = original.frame(&first, id, 1, 0, 0, b"one").await;
        assert_eq!(status, StatusCode::OK);
        let (status, replay_reply) = original.frame(&first, id, 1, 0, 0, b"one").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first_reply, replay_reply);
        let mut replica =
            Raw::new(second.connector.clone(), second.descriptor.ingress, 65535).await;
        assert_eq!(
            replica.frame(&second, id, 0, 0, 1, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            replica.frame(&second, id, 2, 1, 0, b"stale").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(second.server.stats().active_sessions, 0);
        drop(stream);
        drop(original);
        first.finish().await;

        let mut restarted =
            Running::with_ledger(Limits::default(), "<title>Site</title>".into(), ledger).await;
        let mut after = Raw::new(
            restarted.connector.clone(),
            restarted.descriptor.ingress,
            65535,
        )
        .await;
        assert_eq!(
            after.frame(&restarted, id, 0, 0, 1, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            after.frame(&restarted, id, 2, 1, 0, b"stale").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(restarted.server.stats().active_sessions, 0);
        assert_eq!(
            after.frame(&restarted, [162; 32], 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let accepted = restarted.accepted.recv().await.unwrap();
        let (stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        drop(stream);
        drop(after);
        drop(replica);
        second.finish().await;
        restarted.finish().await;
    })
    .await
    .unwrap();
}

struct GatedLedger {
    available: AtomicBool,
    inner: InMemorySessionLedger,
}
impl SessionLedger for GatedLedger {
    fn claim<'a>(&'a self, id: [u8; 32], owner: u64, expires_ms: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            if !self.available.load(Ordering::Acquire) {
                return Err(io::Error::other("store unavailable"));
            }
            self.inner.claim(id, owner, expires_ms).await
        })
    }
    fn verify<'a>(&'a self, id: [u8; 32], owner: u64, next: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            if !self.available.load(Ordering::Acquire) {
                return Err(io::Error::other("store unavailable"));
            }
            self.inner.verify(id, owner, next).await
        })
    }
    fn advance<'a>(&'a self, id: [u8; 32], owner: u64, next: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            if !self.available.load(Ordering::Acquire) {
                return Err(io::Error::other("store unavailable"));
            }
            self.inner.advance(id, owner, next).await
        })
    }
    fn release<'a>(&'a self, id: [u8; 32], owner: u64) -> LedgerFuture<'a> {
        self.inner.release(id, owner)
    }
}

/// Claim and advance succeed. `verify` never does, so a cached reply cannot
/// be served once the ledger fence is gone.
struct VerifyClosed {
    inner: InMemorySessionLedger,
}
impl SessionLedger for VerifyClosed {
    fn claim<'a>(&'a self, id: [u8; 32], owner: u64, expires_ms: u64) -> LedgerFuture<'a> {
        self.inner.claim(id, owner, expires_ms)
    }
    fn verify<'a>(&'a self, _id: [u8; 32], _owner: u64, _next: u64) -> LedgerFuture<'a> {
        Box::pin(async { Err(io::Error::other("fence unavailable")) })
    }
    fn advance<'a>(&'a self, id: [u8; 32], owner: u64, next: u64) -> LedgerFuture<'a> {
        self.inner.advance(id, owner, next)
    }
    fn release<'a>(&'a self, id: [u8; 32], owner: u64) -> LedgerFuture<'a> {
        self.inner.release(id, owner)
    }
}

#[tokio::test]
async fn unavailable_ledger_rejects_open_replay_and_advance() {
    timeout(DEADLINE, async {
        let ledger = Arc::new(GatedLedger {
            available: AtomicBool::new(false),
            inner: InMemorySessionLedger::default(),
        });
        let mut r = Running::with_ledger(
            Limits::default(),
            "<title>Site</title>".into(),
            ledger.clone(),
        )
        .await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let id = [163; 32];
        assert_eq!(
            raw.frame(&r, id, 0, 0, 1, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(r.server.stats().active_sessions, 0);
        ledger.available.store(true, Ordering::Release);
        assert_eq!(raw.frame(&r, id, 0, 0, 1, b"").await.0, StatusCode::OK);
        let accepted = r.accepted.recv().await.unwrap();
        let (stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        ledger.available.store(false, Ordering::Release);
        assert_eq!(
            raw.frame(&r, id, 0, 0, 1, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            raw.frame(&r, id, 1, 0, 0, b"blocked").await.0,
            StatusCode::NOT_FOUND
        );
        drop(stream);
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cached_replay_is_refused_when_the_ledger_fence_is_gone() {
    timeout(DEADLINE, async {
        let ledger = Arc::new(VerifyClosed {
            inner: InMemorySessionLedger::default(),
        });
        let mut running =
            Running::with_ledger(Limits::default(), "<title>Site</title>".into(), ledger).await;
        let mut raw = Raw::new(running.connector.clone(), running.descriptor.ingress, 65535).await;
        let id = [171; 32];
        assert_eq!(
            raw.frame(&running, id, 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let accepted = running.accepted.recv().await.unwrap();
        let (stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        let (status, first) = raw.frame(&running, id, 1, 0, 0, b"one").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!first.is_empty());
        let (status, replay) = raw.frame(&running, id, 1, 0, 0, b"one").await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "cached replay without a ledger fence: {status} {} bytes",
            replay.len()
        );
        drop(stream);
        drop(raw);
        running.finish().await;
    })
    .await
    .unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DelayPoint {
    Claim,
    Verify,
    Advance,
}
struct DelayedLedgerAck {
    inner: InMemorySessionLedger,
    point: DelayPoint,
    committed: Notify,
    release: Notify,
}
impl DelayedLedgerAck {
    async fn hold(&self, point: DelayPoint) {
        if self.point == point {
            self.committed.notify_one();
            self.release.notified().await;
        }
    }
}
impl SessionLedger for DelayedLedgerAck {
    fn claim<'a>(&'a self, id: [u8; 32], owner: u64, expires_ms: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            self.inner.claim(id, owner, expires_ms).await?;
            self.hold(DelayPoint::Claim).await;
            Ok(())
        })
    }
    fn verify<'a>(&'a self, id: [u8; 32], owner: u64, next: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            self.inner.verify(id, owner, next).await?;
            self.hold(DelayPoint::Verify).await;
            Ok(())
        })
    }
    fn advance<'a>(&'a self, id: [u8; 32], owner: u64, next: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            // Model a remote transaction that commits in time but whose success
            // response reaches the process only after its local lease expires.
            self.inner.advance(id, owner, next).await?;
            self.hold(DelayPoint::Advance).await;
            Ok(())
        })
    }
    fn release<'a>(&'a self, id: [u8; 32], owner: u64) -> LedgerFuture<'a> {
        self.inner.release(id, owner)
    }
}

#[tokio::test]
async fn delayed_ledger_ack_cannot_revive_expired_application_upload() {
    timeout(DEADLINE, async {
        let ledger = Arc::new(DelayedLedgerAck {
            inner: InMemorySessionLedger::default(),
            point: DelayPoint::Advance,
            committed: Notify::new(),
            release: Notify::new(),
        });
        let limits = Limits {
            max_lifetime: Duration::from_millis(400),
            ..Limits::default()
        };
        let mut r =
            Running::with_ledger(limits, "<title>Site</title>".into(), ledger.clone()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let id = [164; 32];
        assert_eq!(raw.frame(&r, id, 0, 0, 1, b"").await.0, StatusCode::OK);
        let accepted = r.accepted.recv().await.unwrap();
        let (mut stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        let (reply, ()) = tokio::join!(
            async { raw.frame(&r, id, 1, 0, 0, b"must not upload").await },
            async {
                ledger.committed.notified().await;
                tokio::time::sleep(Duration::from_millis(450)).await;
                ledger.release.notify_one();
            }
        );
        assert_eq!(reply.0, StatusCode::NOT_FOUND);
        let mut bytes = [0; 32];
        match timeout(Duration::from_millis(100), stream.read(&mut bytes)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(n)) => panic!("expired request uploaded {n} application bytes"),
            Err(_) => {}
        }
        drop(stream);
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn delayed_claim_ack_cannot_admit_expired_descriptor() {
    timeout(DEADLINE, async {
        let ledger = Arc::new(DelayedLedgerAck {
            inner: InMemorySessionLedger::default(),
            point: DelayPoint::Claim,
            committed: Notify::new(),
            release: Notify::new(),
        });
        let limits = Limits {
            descriptor_lifetime: Duration::from_millis(400),
            ..Limits::default()
        };
        let mut r =
            Running::with_ledger(limits, "<title>Site</title>".into(), ledger.clone()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let (reply, ()) = tokio::join!(
            async { raw.frame(&r, [165; 32], 0, 0, 1, b"").await },
            async {
                ledger.committed.notified().await;
                tokio::time::sleep(Duration::from_millis(450)).await;
                ledger.release.notify_one();
            }
        );
        assert_eq!(reply.0, StatusCode::NOT_FOUND);
        assert_eq!(r.server.stats().active_sessions, 0);
        assert!(
            r.accepted.try_recv().is_err(),
            "expired OPEN reached application"
        );
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn delayed_verify_ack_cannot_return_cached_reply_after_expiry() {
    timeout(DEADLINE, async {
        let ledger = Arc::new(DelayedLedgerAck {
            inner: InMemorySessionLedger::default(),
            point: DelayPoint::Verify,
            committed: Notify::new(),
            release: Notify::new(),
        });
        let limits = Limits {
            max_lifetime: Duration::from_millis(400),
            ..Limits::default()
        };
        let mut r =
            Running::with_ledger(limits, "<title>Site</title>".into(), ledger.clone()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let id = [166; 32];
        assert_eq!(raw.frame(&r, id, 0, 0, 1, b"").await.0, StatusCode::OK);
        let accepted = r.accepted.recv().await.unwrap();
        let (stream, auth) = accepted.into_parts();
        auth.mark_authenticated().unwrap();
        let (reply, ()) = tokio::join!(async { raw.frame(&r, id, 0, 0, 1, b"").await }, async {
            ledger.committed.notified().await;
            tokio::time::sleep(Duration::from_millis(450)).await;
            ledger.release.notify_one();
        });
        assert_eq!(reply.0, StatusCode::NOT_FOUND);
        assert!(
            r.accepted.try_recv().is_err(),
            "replay admitted a second application"
        );
        drop(stream);
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[path = "support/inner_mtls.rs"]
mod inner_mtls;

#[tokio::test]
async fn initial_descriptor_is_published_and_expired_descriptor_cannot_admit_new_open() {
    timeout(DEADLINE, async {
        let limits = Limits {
            descriptor_lifetime: Duration::from_millis(100),
            ..Limits::default()
        };
        let r = Running::new(limits, "<title>Site</title>".into()).await;
        assert_eq!(r.descriptor.generation, 1);
        assert!(r.server.descriptor().is_ok());
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(r.server.descriptor().is_err());
        assert!(Client::discover(
            r.connector.clone(),
            r.descriptor.ingress,
            &r.settings,
            &r.key,
            &r.limits
        )
        .await
        .is_err());
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        assert_eq!(
            raw.frame(&r, [29; 32], 0, 0, 1, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(r.server.stats().active_sessions, 0);
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn zero_receive_window_and_oversized_body_release_request_quota() {
    timeout(DEADLINE, async {
        let limits = Limits {
            request_timeout: Duration::from_millis(120),
            unauthenticated_timeout: Duration::from_millis(300),
            ..Limits::default()
        };
        let r = Running::new(limits, "x".repeat(32_000)).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 0).await;
        raw.send = raw.send.clone().ready().await.unwrap();
        let (response, _) = raw
            .send
            .send_request(
                Request::builder()
                    .uri("https://site.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let result = timeout(Duration::from_secs(2), response.into_body().data()).await;
        assert!(
            matches!(result, Ok(Some(Err(_))) | Ok(None)),
            "zero-window reply falsely completed with body bytes"
        );
        timeout(Duration::from_secs(2), async {
            while r.server.stats().active_requests != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(raw);
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        assert_eq!(
            raw.frame(&r, [33; 32], 0, 0, 1, &vec![0; r.limits.frame_bytes + 1])
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(r.server.stats().active_sessions, 0);
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn authenticated_application_end_and_max_age_are_fixed_not_poll_renewable() {
    timeout(DEADLINE, async {
        let limits = Limits {
            request_timeout: Duration::from_millis(200),
            max_lifetime: Duration::from_millis(300),
            ..Limits::default()
        };
        let mut r = Running::new(limits, "<title>Site</title>".into()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let open_started = Instant::now();
        assert_eq!(
            raw.frame(&r, [17; 32], 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let open_completed = Instant::now();
        let (application, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        let drop_started = Instant::now();
        drop(application);
        let drop_completed = Instant::now();
        poll_until_expiration(
            &mut raw,
            &r,
            [17; 32],
            (open_started + r.limits.max_lifetime).min(drop_started + r.limits.request_timeout),
            (open_completed + r.limits.max_lifetime).min(drop_completed + r.limits.request_timeout),
        )
        .await;
        until_empty(&r.server).await;
        assert!(auth.mark_authenticated().is_err());
        drop(raw);
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let open_started = Instant::now();
        assert_eq!(
            raw.frame(&r, [18; 32], 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let open_completed = Instant::now();
        let (application, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        poll_until_expiration(
            &mut raw,
            &r,
            [18; 32],
            open_started + r.limits.max_lifetime,
            open_completed + r.limits.max_lifetime,
        )
        .await;
        until_empty(&r.server).await;
        assert!(auth.mark_authenticated().is_err());
        drop(application);
        drop(raw);
        r.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn descriptor_authority_and_outer_certificate_are_verified_before_open() {
    timeout(DEADLINE, async {
        let r = Running::new(Limits::default(), "<title>Site</title>".into()).await;
        let (_, wrong_roots) = configs();
        let wrong = TlsConnector::from(wrong_roots);
        assert!(
            Client::discover(wrong, r.descriptor.ingress, &r.settings, &r.key, &r.limits)
                .await
                .is_err()
        );
        let mut foreign = r.descriptor.clone();
        foreign.authority = "other.test".into();
        assert!(Client::connect(
            r.connector.clone(),
            &r.settings,
            foreign,
            r.key.clone(),
            r.limits.clone()
        )
        .await
        .is_err());
        let mut expired = r.descriptor.clone();
        expired.expires_unix_ms = 1;
        assert!(Client::connect(
            r.connector.clone(),
            &r.settings,
            expired,
            r.key.clone(),
            r.limits.clone()
        )
        .await
        .is_err());
        assert_eq!(r.server.stats().active_sessions, 0);
        assert!(r.key.header_value().is_sensitive());
        assert_eq!(format!("{:?}", r.key), "Credential([redacted])");
        r.finish().await;
    })
    .await
    .unwrap();
}

/// Blocks only the empty poll's `advance` (expected sequence 1). The upload
/// that arrives while that commit is in flight must still be able to commit.
struct HoldEmptyCommit {
    inner: InMemorySessionLedger,
    block: AtomicBool,
    entered: AtomicBool,
    release: Notify,
}
impl SessionLedger for HoldEmptyCommit {
    fn claim<'a>(&'a self, id: [u8; 32], owner: u64, expires_ms: u64) -> LedgerFuture<'a> {
        self.inner.claim(id, owner, expires_ms)
    }
    fn verify<'a>(&'a self, id: [u8; 32], owner: u64, next: u64) -> LedgerFuture<'a> {
        self.inner.verify(id, owner, next)
    }
    fn advance<'a>(&'a self, id: [u8; 32], owner: u64, expected_next: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            if expected_next == 1 && self.block.load(Ordering::Acquire) {
                self.entered.store(true, Ordering::Release);
                loop {
                    let notified = self.release.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !self.block.load(Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                }
            }
            self.inner.advance(id, owner, expected_next).await
        })
    }
    fn release<'a>(&'a self, id: [u8; 32], owner: u64) -> LedgerFuture<'a> {
        self.inner.release(id, owner)
    }
}

/// The empty poll holds `exchange_lock` inside `ledger.advance`. The next
/// upload calls `downloads.wake()` and then waits for that lock. The poll
/// commits afterwards, records the epoch the upload already moved, and would
/// sleep for the whole 10–25s hold: nothing wakes it again, and there is no
/// download. Releasing the ledger must let the poll finish at once, still
/// with an empty body.
#[tokio::test]
async fn upload_during_a_held_poll_commit_wakes_without_a_download() {
    timeout(DEADLINE, async {
        let ledger = Arc::new(HoldEmptyCommit {
            inner: InMemorySessionLedger::default(),
            block: AtomicBool::new(true),
            entered: AtomicBool::new(false),
            release: Notify::new(),
        });
        let mut running = Running::with_ledger(
            Limits::default(),
            "<title>Site</title>".into(),
            ledger.clone(),
        )
        .await;
        let mut raw = Raw::new(running.connector.clone(), running.descriptor.ingress, 65535).await;
        let id = [0x71; 32];
        assert_eq!(
            raw.frame(&running, id, 0, 0, 1, b"").await.0,
            StatusCode::OK
        );
        let (application, authentication) = running.accepted.recv().await.unwrap().into_parts();
        authentication.mark_authenticated().unwrap();
        let mut poll = spawn_frame(&raw, &running, id, 1, 0, b"");
        timeout(Duration::from_secs(2), async {
            while !ledger.entered.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("empty poll never reached ledger advance");
        let upload = spawn_frame(&raw, &running, id, 2, 0, b"upload");
        timeout(Duration::from_secs(2), async {
            while running.server.stats().active_requests < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("upload was not admitted while the poll held the ledger");
        // The upload has called wake() and is blocked on the exchange lock.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !poll.is_finished(),
            "poll committed before the upload was waiting on it"
        );
        ledger.block.store(false, Ordering::Release);
        ledger.release.notify_waiters();
        let (status, body) = timeout(Duration::from_millis(800), &mut poll)
            .await
            .expect("poll stayed held after the upload committed")
            .unwrap()
            .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body.len(),
            45,
            "poll carried a download ({} bytes)",
            body.len()
        );
        let (upload_status, _) = timeout(Duration::from_secs(2), upload)
            .await
            .expect("upload did not commit")
            .unwrap()
            .unwrap();
        assert_eq!(upload_status, StatusCode::OK);
        drop(application);
        drop(raw);
        until_empty(&running.server).await;
        running.finish().await;
    })
    .await
    .unwrap();
}

struct HoldAdvance {
    inner: InMemorySessionLedger,
    hold: std::sync::atomic::AtomicBool,
    release: Notify,
}
impl SessionLedger for HoldAdvance {
    fn claim<'a>(&'a self, id: [u8; 32], owner: u64, expires_ms: u64) -> LedgerFuture<'a> {
        self.inner.claim(id, owner, expires_ms)
    }
    fn verify<'a>(&'a self, id: [u8; 32], owner: u64, next: u64) -> LedgerFuture<'a> {
        self.inner.verify(id, owner, next)
    }
    fn advance<'a>(&'a self, id: [u8; 32], owner: u64, expected_next: u64) -> LedgerFuture<'a> {
        Box::pin(async move {
            if self.hold.load(Ordering::Acquire) {
                self.release.notified().await;
            }
            self.inner.advance(id, owner, expected_next).await
        })
    }
    fn release<'a>(&'a self, id: [u8; 32], owner: u64) -> LedgerFuture<'a> {
        self.inner.release(id, owner)
    }
}

#[tokio::test]
async fn four_in_flight_posts_echo_each_byte_once() {
    timeout(DEADLINE, async {
        let hold = Arc::new(HoldAdvance {
            inner: InMemorySessionLedger::default(),
            hold: std::sync::atomic::AtomicBool::new(true),
            release: Notify::new(),
        });
        let mut running = Running::with_ledger(
            Limits {
                in_flight: 4,
                ..Limits::default()
            },
            "<title>Site</title>".into(),
            hold.clone(),
        )
        .await;
        let client = running.client().await;
        let (mut application, authentication) = running.accepted.recv().await.unwrap().into_parts();
        authentication.mark_authenticated().unwrap();
        let frame = running.limits.frame_bytes;
        // A position-dependent pattern: a reordered, lost or repeated chunk
        // changes the bytes, which a constant fill would not show.
        let payload: Vec<u8> = (0..frame * 4).map(|at| (at % 251) as u8).collect();
        let expected = payload.clone();
        let check = payload.clone();
        let echo = tokio::spawn(async move {
            let mut buf = vec![0u8; frame];
            let mut forwarded = 0usize;
            while forwarded < expected.len() {
                let n = application.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                application.write_all(&buf[..n]).await.unwrap();
                forwarded += n;
            }
        });
        let (mut reader, mut writer) = tokio::io::split(client);
        let write = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if running.server.stats().active_requests >= 4 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "saw {} requests in flight",
                running.server.stats().active_requests
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        hold.hold.store(false, Ordering::Release);
        hold.release.notify_waiters();
        write.await.unwrap();
        let mut got = vec![0u8; frame * 4];
        reader.read_exact(&mut got).await.unwrap();
        assert!(got == check, "echo differs from the upload");
        echo.await.unwrap();
        running.finish().await;
    })
    .await
    .unwrap();
}

/// One frame on a cloned sender, so several requests can be in flight.
fn spawn_frame(
    raw: &Raw,
    r: &Running,
    id: [u8; 32],
    sequence: u64,
    flags: u8,
    data: &'static [u8],
) -> JoinHandle<io::Result<(StatusCode, Bytes)>> {
    let request = Request::builder()
        .method("POST")
        .uri(format!("https://site.test{}", r.descriptor.path))
        .header("content-type", "application/octet-stream")
        .header(KEY_HEADER, r.key.header_value())
        .body(())
        .unwrap();
    let body = frame(id, sequence, sequence.saturating_sub(1), flags, data);
    let send = raw.send.clone();
    tokio::spawn(async move {
        let broken = || io::Error::new(io::ErrorKind::BrokenPipe, "request reset");
        let mut send = send.ready().await.map_err(|_| broken())?;
        let (response, mut stream) = send.send_request(request, false).map_err(|_| broken())?;
        stream.send_data(body, true).map_err(|_| broken())?;
        let response = response.await.map_err(|_| broken())?;
        let status = response.status();
        let mut receive = response.into_body();
        let mut collected = BytesMut::new();
        while let Some(chunk) = receive.data().await {
            let chunk = chunk.map_err(|_| broken())?;
            let _ = receive.flow_control().release_capacity(chunk.len());
            collected.extend_from_slice(&chunk);
        }
        Ok((status, collected.freeze()))
    })
}

/// One held empty POST plus an upload is the least a long-poll client needs.
/// With a window of one, a held poll leaves no request to carry the upload
/// that would wake it, so the upload waits out the whole 10–25 s hold.
#[test]
fn a_window_of_one_is_refused() {
    let one = Limits {
        in_flight: 1,
        ..Limits::default()
    };
    assert!(one.validate().is_err(), "in_flight 1 accepted");
    let two = Limits {
        in_flight: 2,
        ..Limits::default()
    };
    assert!(two.validate().is_ok());
}

/// Only a held empty POST may outlive request_timeout. An upload whose commit
/// is stuck (here: the ledger) ends at request_timeout, as it did before the
/// long-poll, instead of holding a request permit until the hold backstop.
#[tokio::test]
async fn a_stuck_upload_still_ends_at_request_timeout() {
    timeout(DEADLINE, async {
        let hold = Arc::new(HoldAdvance {
            inner: InMemorySessionLedger::default(),
            hold: std::sync::atomic::AtomicBool::new(false),
            release: Notify::new(),
        });
        let limits = Limits {
            request_timeout: Duration::from_millis(400),
            ..Limits::default()
        };
        let mut r = Running::with_ledger(limits, "<title>Site</title>".into(), hold.clone()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let id = [0x44; 32];
        assert_eq!(raw.frame(&r, id, 0, 0, 1, b"").await.0, StatusCode::OK);
        let (application, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        hold.hold.store(true, Ordering::Release);
        let started = Instant::now();
        let stuck = spawn_frame(&raw, &r, id, 1, 0, b"stuck");
        let result = timeout(Duration::from_secs(3), stuck).await;
        let elapsed = started.elapsed();
        hold.hold.store(false, Ordering::Release);
        hold.release.notify_waiters();
        let (status, _) = result
            .expect("upload request outlived request_timeout")
            .unwrap()
            .unwrap();
        assert_ne!(status, StatusCode::OK);
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
        drop(application);
        drop(raw);
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

/// Each quiet session may hold one empty POST, and all of them together at
/// most half of max_requests, so held polls never starve uploads of request
/// permits. A poll past that cap is answered at once.
#[tokio::test]
async fn held_polls_take_at_most_half_the_request_permits() {
    timeout(DEADLINE, async {
        let limits = Limits {
            max_requests: 4,
            in_flight: 2,
            ..Limits::default()
        };
        let mut r = Running::new(limits, "<title>Site</title>".into()).await;
        let mut sessions = Vec::new();
        for index in 0..3u8 {
            let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
            let id = [0x50 + index; 32];
            assert_eq!(raw.frame(&r, id, 0, 0, 1, b"").await.0, StatusCode::OK);
            let (application, auth) = r.accepted.recv().await.unwrap().into_parts();
            auth.mark_authenticated().unwrap();
            sessions.push((raw, id, application));
        }
        let polls: Vec<_> = sessions
            .iter()
            .map(|(raw, id, _)| spawn_frame(raw, &r, *id, 1, 0, b""))
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let answered = polls.iter().filter(|poll| poll.is_finished()).count();
        let active = r.server.stats().active_requests;
        assert!(
            answered >= 1 && active <= 2,
            "{answered} of 3 quiet polls answered, {active} of 4 permits held"
        );
        for poll in polls {
            poll.abort();
        }
        drop(sessions);
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

/// With a single request permit a held poll would be every permit, and the
/// upload that should wake it could not be admitted. Such a server answers
/// empty POSTs at once.
#[tokio::test]
async fn a_single_request_permit_is_never_held() {
    timeout(DEADLINE, async {
        let limits = Limits {
            max_requests: 1,
            in_flight: 2,
            ..Limits::default()
        };
        let mut r = Running::new(limits, "<title>Site</title>".into()).await;
        let mut raw = Raw::new(r.connector.clone(), r.descriptor.ingress, 65535).await;
        let id = [0x58; 32];
        assert_eq!(raw.frame(&r, id, 0, 0, 1, b"").await.0, StatusCode::OK);
        let (application, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        let poll = spawn_frame(&raw, &r, id, 1, 0, b"");
        let answered = timeout(Duration::from_secs(2), poll).await;
        assert!(answered.is_ok(), "the only request permit was held");
        assert_eq!(answered.unwrap().unwrap().unwrap().0, StatusCode::OK);
        drop(application);
        drop(raw);
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

/// The operator may choose any window up to 16 and every client must accept
/// it. The macOS extension and the carrier client connect with
/// `Limits::default()`, whose own window is the server default of four.
#[tokio::test]
async fn a_default_client_accepts_the_operators_deepest_window() {
    timeout(DEADLINE, async {
        let mut r = Running::new(
            Limits {
                in_flight: 16,
                ..Limits::default()
            },
            "<title>Site</title>".into(),
        )
        .await;
        assert_eq!(r.descriptor.in_flight, 16);
        let mut stream = Client::connect(
            r.connector.clone(),
            &r.settings,
            r.descriptor.clone(),
            r.key.clone(),
            Limits::default(),
        )
        .await
        .expect("default client refused a 16-deep descriptor");
        let (mut application, auth) = r.accepted.recv().await.unwrap().into_parts();
        auth.mark_authenticated().unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        application.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        drop(stream);
        drop(application);
        until_empty(&r.server).await;
        r.finish().await;
    })
    .await
    .unwrap();
}

fn verified_descriptor_json() -> Vec<u8> {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000;
    format!(
        r#"{{"version":1,"authority":"site.test","ingress":"127.0.0.1:9","path":"/response/abcdef","generation":1,"expires_unix_ms":{expires},"frame_bytes":1024,"in_flight":4}}"#
    )
    .into_bytes()
}

/// One verified TLS + HTTP/2 answer. `discover` is the only client.
async fn discover_fixed_body(body: Vec<u8>) -> io::Result<Descriptor> {
    discover_fixed_reply(body, false).await
}

/// [`discover_fixed_body`], optionally ending the 200 answer with trailers
/// instead of END_STREAM on the last DATA frame.
async fn discover_fixed_reply(body: Vec<u8>, trailers: bool) -> io::Result<Descriptor> {
    let (acceptor, trusted) = configs();
    let connector = TlsConnector::from(trusted);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let payload = Bytes::from(body);
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut connection = h2::server::handshake(tls).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        let reply = async move {
            let mut incoming = request.into_body();
            while let Some(chunk) = incoming.data().await {
                let chunk = chunk.unwrap();
                incoming
                    .flow_control()
                    .release_capacity(chunk.len())
                    .unwrap();
            }
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            // A peer that stops reading early may reset the stream; the
            // fixture does not care whether the rest of the body landed.
            if trailers {
                let _ = send.send_data(payload, false);
                let mut extra = http::HeaderMap::new();
                extra.insert("grpc-status", http::HeaderValue::from_static("0"));
                let _ = send.send_trailers(extra);
            } else {
                let _ = send.send_data(payload, true);
            }
        };
        let drive = async { while let Some(Ok(_)) = connection.accept().await {} };
        tokio::join!(reply, drive);
    });
    let settings = ClientSettings {
        authority: "site.test".into(),
        descriptor_path: "/private/descriptor".into(),
        credential_file: PathBuf::from(if cfg!(windows) {
            "C:/fixture/private/key"
        } else {
            "/fixture/private/key"
        }),
    };
    let outcome = Client::discover(
        connector,
        address,
        &settings,
        &credential(),
        &Limits::default(),
    )
    .await;
    match timeout(Duration::from_secs(2), task).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Ok(Err(error)) => panic!("descriptor fixture ended early: {error}"),
        Err(_) => panic!("descriptor fixture did not finish"),
    }
    outcome
}

/// A descriptor that arrived on verified TLS and cannot be parsed is a policy
/// refusal. `validate` is not called: missing `authority`, a wrong field type
/// and an unknown field fail in `serde_json` first.
#[tokio::test]
async fn discover_rejects_a_schema_error_as_descriptor_policy() {
    timeout(DEADLINE, async {
        let parsed = discover_fixed_body(verified_descriptor_json())
            .await
            .expect("the same fixture must deliver a descriptor that parses");
        assert_eq!(parsed.authority, "site.test");
        assert_eq!(parsed.in_flight, 4);
        let cases = [
            (
                "missing authority",
                r#"{"version":1,"ingress":"127.0.0.1:9","path":"/response/abcdef","generation":1,"expires_unix_ms":1,"frame_bytes":1024,"in_flight":4}"#,
            ),
            (
                "wrong field type",
                r#"{"version":1,"authority":1,"ingress":"127.0.0.1:9","path":"/response/abcdef","generation":1,"expires_unix_ms":1,"frame_bytes":1024,"in_flight":4}"#,
            ),
            (
                "unknown field",
                r#"{"version":1,"authority":"site.test","ingress":"127.0.0.1:9","path":"/response/abcdef","generation":1,"expires_unix_ms":1,"frame_bytes":1024,"in_flight":4,"unlisted":true}"#,
            ),
        ];
        for (name, body) in cases {
            let error = discover_fixed_body(body.as_bytes().to_vec())
                .await
                .expect_err(name);
            assert!(
                aegis_web_carrier::is_descriptor_policy(&error),
                "{name}: schema error must stop as descriptor policy, got {error} ({:?})",
                error.kind()
            );
            let text = error.to_string();
            assert!(
                !text.contains("unlisted") && !text.contains("site.test") && !text.contains("authority"),
                "{name}: parser text leaked: {text}"
            );
        }
    })
    .await
    .unwrap();
}

/// A verified 200 answer that is longer than any descriptor, or that ends in
/// trailers, is not a descriptor either. It used to come back as a plain
/// `rejected()`, which the client reports as a dead carrier and fails over.
#[tokio::test]
async fn discover_rejects_an_oversized_or_trailered_descriptor_as_policy() {
    timeout(DEADLINE, async {
        // The same valid descriptor, padded with JSON whitespace past the
        // 4096 byte bound. Without the bound it would parse.
        let mut padded = verified_descriptor_json();
        let close = padded.pop().expect("closing brace");
        padded.extend_from_slice(&[b' '; 4200]);
        padded.push(close);
        assert!(padded.len() > 4096);
        let parsed: Descriptor = serde_json::from_slice(&padded).expect("padding is valid JSON");
        assert_eq!(parsed.authority, "site.test");
        let oversized = discover_fixed_body(padded)
            .await
            .expect_err("oversized descriptor");
        assert!(
            aegis_web_carrier::is_descriptor_policy(&oversized),
            "oversized descriptor must stop as descriptor policy, got {oversized} ({:?})",
            oversized.kind()
        );

        let parsed = discover_fixed_reply(verified_descriptor_json(), true).await;
        let trailered = parsed.expect_err("descriptor with trailers");
        assert!(
            aegis_web_carrier::is_descriptor_policy(&trailered),
            "descriptor with trailers must stop as descriptor policy, got {trailered} ({:?})",
            trailered.kind()
        );
    })
    .await
    .unwrap();
}
