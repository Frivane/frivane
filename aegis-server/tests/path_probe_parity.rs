//! Controlled pre-authentication probes against a real loopback relay
//! (audit finding 8). Every request to a mount this relay does not accept,
//! including the legacy branded, shared-catalog and secure-carrier mounts,
//! must receive the relay's single decoy: same status, headers except `Date`,
//! body and an immediate bounded answer. Synthetic credentials only.
//!
//! Scope: response class/bytes and coarse timing on loopback after TLS. This
//! does not measure TLS/H2/QUIC fingerprints, valid-route/invalid-auth
//! behaviour (the per-install route is a bundle secret) or deployed parity.

use aegis_server::config::{ServerConfig, TransportConfig};
use bytes::Bytes;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

#[path = "path_probe_parity/own_wire.rs"]
mod own_wire;

const LEGACY_WEBSOCKET: &str = "/aegis/ws";
const LEGACY_GRPC: &str = "/aegis.tunnel.v1.TunnelService/Open";
const PER_INSTALL_WEBSOCKET: &str = "/live/5f0c9a7e31d84b62a9e0c3f1";
const PER_INSTALL_GRPC: &str = "/n7d2e4a19b0c63f58e2a1d4c7.v1.Stream/Connect";
/// No probe may wait for the admission deadline (10 s below).
const ANSWER_BOUND: Duration = Duration::from_secs(2);

struct Relay {
    addr: SocketAddr,
    connector_h1: TlsConnector,
    connector_h2: TlsConnector,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    _dir: tempfile::TempDir,
}

impl Relay {
    async fn start(transport: TransportConfig) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().expect("tempdir");
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".into()]).expect("rcgen");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).expect("write cert");
        std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let limits = aegis_server::config::ServerLimits {
            read_timeout_ms: 10_000,
            ..Default::default()
        };
        let transport = TransportConfig {
            quic_required: false,
            ..transport
        };
        let cfg = ServerConfig {
            research: None,
            listen: "127.0.0.1:0".into(),
            cert: cert_path.clone(),
            key: key_path,
            auth_token: "6d1f0c4b9e2a7d3851c0f6e4a2b9d7c35e1a0f8b6c4d2e9a7b5c3d1e0f9a8b76".into(),
            legacy_auth_tokens: Vec::new(),
            process_alias: None,
            logging: Default::default(),
            fallback: "close".into(),
            limits,
            // Probe answers must not depend on accumulated failures.
            rate_limit: aegis_server::config::RateLimitConfig {
                enabled: false,
                ..Default::default()
            },
            target_policy: Default::default(),
            transport,
            bundle_endpoint: Default::default(),
        };
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            aegis_server::run_server_with_bound_ready_and_shutdown(cfg, ready_tx, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });
        let addr = tokio::time::timeout(Duration::from_secs(10), ready_rx)
            .await
            .expect("bounded readiness")
            .expect("listener ready");
        let mut roots = rustls::RootCertStore::empty();
        let pem = std::fs::read(&cert_path).expect("read cert");
        for c in CertificateDer::pem_reader_iter(&mut std::io::BufReader::new(pem.as_slice())) {
            roots.add(c.expect("pem cert")).expect("add root");
        }
        let connector = |alpn: &[u8]| {
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            config.alpn_protocols = vec![alpn.to_vec()];
            TlsConnector::from(Arc::new(config))
        };
        Self {
            addr,
            connector_h1: connector(b"http/1.1"),
            connector_h2: connector(b"h2"),
            shutdown: Some(shutdown_tx),
            server,
            _dir: dir,
        }
    }

    async fn tls(&self, h2: bool) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let tcp = tokio::net::TcpStream::connect(self.addr)
            .await
            .expect("tcp connect");
        let name: ServerName = "localhost".to_string().try_into().unwrap();
        let connector = if h2 {
            &self.connector_h2
        } else {
            &self.connector_h1
        };
        let tls = connector.connect(name, tcp).await.expect("tls handshake");
        let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        assert_eq!(
            negotiated.as_deref(),
            Some(if h2 { &b"h2"[..] } else { &b"http/1.1"[..] })
        );
        tls
    }

    /// Raw HTTP/1.1 exchange: the complete answer up to close, and its time.
    async fn h1(&self, request: &str) -> (String, Duration) {
        let mut tls = self.tls(false).await;
        let started = Instant::now();
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 2048];
        let read = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        bytes.extend_from_slice(&chunk[..n]);
                        // A 101 keeps the socket open for the tunnel request.
                        if bytes.starts_with(b"HTTP/1.1 101")
                            && bytes.windows(4).any(|w| w == b"\r\n\r\n")
                        {
                            break;
                        }
                        assert!(bytes.len() <= 16 * 1024, "bounded capture");
                    }
                }
            }
        })
        .await;
        assert!(read.is_ok(), "HTTP/1.1 answer within capture bound");
        (
            String::from_utf8(bytes).expect("textual answer"),
            started.elapsed(),
        )
    }

    /// One HTTP/2 request on a fresh connection.
    async fn h2(&self, method: &str, path: &str, websocket: bool) -> Result<H2Answer, String> {
        let tls = self.tls(true).await;
        let (sender, connection) = h2::client::handshake(tls).await.expect("h2 handshake");
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut sender = sender.ready().await.expect("h2 ready");
        if websocket {
            // RFC 8441 needs the relay's SETTINGS; the driver applies them.
            for _ in 0..200 {
                if sender.is_extended_connect_protocol_enabled() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        let started = Instant::now();
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://localhost{path}"));
        if websocket {
            assert!(sender.is_extended_connect_protocol_enabled());
            request = request
                .extension(h2::ext::Protocol::from("websocket"))
                .header("sec-websocket-version", "13");
        } else if method == "POST" {
            request = request
                .header("content-type", "application/grpc")
                .header("te", "trailers");
        }
        let request = request.body(()).unwrap();
        let end_of_stream = method == "GET";
        let (response, mut send) = sender
            .send_request(request, end_of_stream)
            .map_err(|error| error.to_string())?;
        if method == "POST" {
            // A syntactically valid gRPC frame holding no credential.
            let mut frame = vec![0, 0, 0, 0, 16];
            frame.extend_from_slice(&[0x5a; 16]);
            // The decoy may already have closed the stream; its answer is
            // what is compared, not whether the body was consumed.
            let _ = send.send_data(Bytes::from(frame), true);
        }
        let answer = tokio::time::timeout(Duration::from_secs(5), async {
            let response = response.await.map_err(|error| error.to_string())?;
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .filter(|(name, _)| name.as_str() != "date")
                .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
                .collect::<Vec<_>>();
            let has_date = response.headers().contains_key("date");
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            if status != 200 {
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.map_err(|error| error.to_string())?;
                    let _ = body.flow_control().release_capacity(chunk.len());
                    bytes.extend_from_slice(&chunk);
                    assert!(bytes.len() <= 16 * 1024, "bounded capture");
                }
            }
            Ok::<_, String>(H2Answer {
                status,
                headers,
                has_date,
                body: bytes,
                elapsed: started.elapsed(),
            })
        })
        .await
        .map_err(|_| "no HTTP/2 answer within capture bound".to_owned())?;
        driver.abort();
        answer
    }

    async fn stop(mut self) {
        let _ = self.shutdown.take().unwrap().send(());
        let _ = tokio::time::timeout(Duration::from_secs(10), &mut self.server).await;
    }
}

#[derive(Debug, PartialEq)]
struct H2Answer {
    status: u16,
    headers: Vec<(String, String)>,
    has_date: bool,
    body: Vec<u8>,
    elapsed: Duration,
}

fn normalize_date(answer: &str) -> String {
    answer
        .split("\r\n")
        .map(|line| {
            if line.to_ascii_lowercase().starts_with("date:") {
                "Date: <normalized>"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn upgrade(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
}

fn plain_get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n\r\n")
}

fn per_install_transport() -> TransportConfig {
    TransportConfig {
        websocket_path: PER_INSTALL_WEBSOCKET.into(),
        websocket_path_pool: Vec::new(),
        grpc_path: PER_INSTALL_GRPC.into(),
        grpc_path_pool: Vec::new(),
        ..Default::default()
    }
}

/// Mounts a prober can enumerate from public source.
const ENUMERABLE_WEBSOCKET: [&str; 6] = [
    LEGACY_WEBSOCKET,
    "/socket",
    "/ws",
    "/realtime/connect",
    "/v2/device/ws",
    "/socket?transport=websocket",
];
const ENUMERABLE_GRPC: [&str; 5] = [
    LEGACY_GRPC,
    "/rpc.Tunnel/Open",
    "/cdn.tunnel.v1.Session/Open",
    "/grpc.gateway.v1.Proxy/Connect",
    "/tunnel.v1.Channel/Connect",
];

#[tokio::test]
async fn per_install_relay_answers_every_unaccepted_http1_probe_with_one_decoy() {
    let relay = Relay::start(per_install_transport()).await;
    let (reference, reference_time) = relay.h1(&plain_get("/f3a9c1d07b2e")).await;
    assert!(reference_time < ANSWER_BOUND, "{reference_time:?}");
    let reference = normalize_date(&reference);
    assert!(!reference.starts_with("HTTP/1.1 101") && !reference.starts_with("HTTP/1.1 200"));
    assert!(reference.contains("\r\nDate: <normalized>\r\n"));
    // Positive control: the per-install route is live, so the decoys below are
    // a routing decision and not a broken listener.
    let (accepted, _) = relay.h1(&upgrade(PER_INSTALL_WEBSOCKET)).await;
    assert!(accepted.starts_with("HTTP/1.1 101"), "{accepted}");
    let mut probes = vec![upgrade("/f3a9c1d07b2e"), plain_get(LEGACY_WEBSOCKET)];
    probes.extend(ENUMERABLE_WEBSOCKET.iter().map(|path| upgrade(path)));
    probes.push(upgrade(&format!("{PER_INSTALL_WEBSOCKET}/")));
    for probe in probes {
        let (answer, elapsed) = relay.h1(&probe).await;
        assert_eq!(
            normalize_date(&answer),
            reference,
            "probe distinguishes the relay: {probe:?}"
        );
        assert!(elapsed < ANSWER_BOUND, "{probe:?} took {elapsed:?}");
    }
    relay.stop().await;
}

#[tokio::test]
async fn per_install_relay_answers_every_unaccepted_h2_probe_with_one_decoy() {
    let relay = Relay::start(per_install_transport()).await;
    let reference = relay
        .h2("POST", "/f3a9c1d07b2e.v1.Probe/Open", false)
        .await
        .expect("decoy answer");
    assert!(reference.elapsed < ANSWER_BOUND, "{:?}", reference.elapsed);
    assert!(reference.has_date);
    assert!(matches!(reference.status, 403 | 404 | 410), "{reference:?}");
    // The h2 decoy is the same origin answer as the HTTP/1.1 decoy.
    let (h1, _) = relay.h1(&plain_get("/f3a9c1d07b2e")).await;
    assert!(h1.starts_with(&format!("HTTP/1.1 {} ", reference.status)));
    assert!(h1.as_bytes().ends_with(&reference.body));
    // Positive control: RFC 8441 CONNECT reaches the per-install route.
    let accepted = relay
        .h2("CONNECT", PER_INSTALL_WEBSOCKET, true)
        .await
        .expect("extended CONNECT answer");
    assert_eq!(accepted.status, 200);
    let mut probes: Vec<(&str, String, bool)> = vec![
        ("GET", "/f3a9c1d07b2e".into(), false),
        ("CONNECT", "/f3a9c1d07b2e".into(), true),
    ];
    probes.extend(
        ENUMERABLE_GRPC
            .iter()
            .map(|path| ("POST", path.to_string(), false)),
    );
    probes.extend(
        ENUMERABLE_WEBSOCKET
            .iter()
            .map(|path| ("CONNECT", path.to_string(), true)),
    );
    for (method, path, websocket) in probes {
        let answer = relay
            .h2(method, &path, websocket)
            .await
            .unwrap_or_else(|error| panic!("{method} {path}: no decoy answer: {error}"));
        assert_eq!(
            (
                answer.status,
                &answer.headers,
                answer.has_date,
                &answer.body
            ),
            (reference.status, &reference.headers, true, &reference.body),
            "probe distinguishes the relay: {method} {path}"
        );
        assert!(
            answer.elapsed < ANSWER_BOUND,
            "{method} {path} took {:?}",
            answer.elapsed
        );
    }
    relay.stop().await;
}

#[tokio::test]
async fn default_relay_treats_legacy_branded_mounts_as_unknown() {
    let relay = Relay::start(TransportConfig::default()).await;
    let (reference, _) = relay.h1(&plain_get("/f3a9c1d07b2e")).await;
    let (legacy, elapsed) = relay.h1(&upgrade(LEGACY_WEBSOCKET)).await;
    assert_eq!(normalize_date(&legacy), normalize_date(&reference));
    assert!(elapsed < ANSWER_BOUND);
    let reference = relay
        .h2("POST", "/f3a9c1d07b2e.v1.Probe/Open", false)
        .await
        .unwrap();
    let legacy = relay.h2("POST", LEGACY_GRPC, false).await.unwrap();
    assert_eq!(
        (legacy.status, legacy.headers, legacy.body),
        (reference.status, reference.headers, reference.body)
    );
    relay.stop().await;
}

#[tokio::test]
async fn explicitly_migrated_relay_still_serves_legacy_profiles() {
    // Exact pools written by the installer before per-install paths.
    let transport: TransportConfig = toml::from_str(
        r#"
websocket_path = "/socket"
grpc_path = "/rpc.Tunnel/Open"
websocket_path_pool = ["/ws", "/realtime/connect", "/aegis/ws"]
grpc_path_pool = ["/cdn.tunnel.v1.Session/Open", "/grpc.gateway.v1.Proxy/Connect", "/aegis.tunnel.v1.TunnelService/Open"]
"#,
    )
    .unwrap();
    let relay = Relay::start(transport).await;
    let (legacy, _) = relay.h1(&upgrade(LEGACY_WEBSOCKET)).await;
    assert!(legacy.starts_with("HTTP/1.1 101"), "{legacy}");
    let legacy = relay.h2("CONNECT", LEGACY_WEBSOCKET, true).await.unwrap();
    assert_eq!(legacy.status, 200);
    relay.stop().await;
}
