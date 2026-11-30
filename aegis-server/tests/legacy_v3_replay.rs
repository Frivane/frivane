//! A repeated legacy v3 frame is refused on every carrier before a second
//! target connection. A freshly sealed frame, the client's ordinary next
//! attempt, is still admitted.

use aegis_core::build_connect_udp_path;
use aegis_core::tunnel::{
    encode_stream_frame, open_tunnel_response, seal_tunnel_datagram_request, seal_tunnel_request,
    TunnelRequest, TunnelStatus,
};
use bytes::{Buf, Bytes};
use futures::{SinkExt, StreamExt};
use h3::ext::Protocol;
use h3_datagram::datagram_handler::HandleDatagramsExt;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const SECRET: &str = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

struct H3Client {
    /// Quinn stops sending when this endpoint is dropped, so it stays alive
    /// until the attempt has observed the target.
    #[allow(dead_code)]
    _endpoint: quinn::Endpoint,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: h3::client::Connection<h3_quinn::Connection, Bytes>,
}

struct Env {
    cfg: aegis_server::config::ServerConfig,
    cert_path: std::path::PathBuf,
    tcp_port: u16,
    udp_port: u16,
    tcp_hits: Arc<AtomicUsize>,
    udp_hits: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
}

#[tokio::test]
async fn replay_on_each_legacy_carrier_stops_before_the_target() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let env = Env::start().await;
    env.raw_tls().await;
    env.websocket().await;
    env.grpc(false).await;
    env.grpc(true).await;
    env.masque_tcp().await;
    env.masque_udp().await;
}

impl Env {
    async fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".into()]).expect("rcgen");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let (tcp_port, tcp_hits) = spawn_tcp_counter().await;
        let (udp_port, udp_hits) = spawn_udp_counter().await;
        let cfg = server_config(cert_path.clone(), key_path);
        let server_cfg = cfg.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            aegis_server::run_server_with_ready(server_cfg, Some(ready_tx))
                .await
                .expect("relay");
        });
        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .expect("relay did not become ready")
            .unwrap();
        Self {
            cfg,
            cert_path,
            tcp_port,
            udp_port,
            tcp_hits,
            udp_hits,
            _dir: dir,
        }
    }

    /// The server challenge replaces the v3 frame on raw TLS: not even the
    /// first copy opens a target, so there is nothing to replay there.
    #[cfg(feature = "legacy-challenge-v1")]
    async fn raw_tls(&self) {
        let before = self.tcp_hits.load(Ordering::SeqCst);
        let frame = self.seal(false, self.tcp_port);
        for _ in 0..2 {
            assert!(
                !self.raw_opened(frame.clone()).await,
                "v3 raw TLS was admitted beside the challenge"
            );
        }
        self.stays(&self.tcp_hits, before).await;
    }

    #[cfg(not(feature = "legacy-challenge-v1"))]
    async fn raw_tls(&self) {
        let frame = self.seal(false, self.tcp_port);
        let before = self.tcp_hits.load(Ordering::SeqCst);
        assert!(
            self.raw_opened(frame.clone()).await,
            "first raw TLS did not open"
        );
        self.wait(&self.tcp_hits, before + 1).await;
        let after = self.tcp_hits.load(Ordering::SeqCst);
        assert!(
            !self.raw_opened(frame).await,
            "replayed raw TLS was admitted"
        );
        self.stays(&self.tcp_hits, after).await;
        let fresh = self.seal(false, self.tcp_port);
        assert!(self.raw_opened(fresh).await, "fresh raw TLS was refused");
        self.wait(&self.tcp_hits, after + 1).await;
    }

    async fn websocket(&self) {
        let frame = self.seal(false, self.tcp_port);
        let before = self.tcp_hits.load(Ordering::SeqCst);
        assert!(
            self.ws_opened(frame.clone()).await,
            "first websocket did not open"
        );
        self.wait(&self.tcp_hits, before + 1).await;
        let after = self.tcp_hits.load(Ordering::SeqCst);
        assert!(
            !self.ws_opened(frame).await,
            "replayed websocket was admitted"
        );
        self.stays(&self.tcp_hits, after).await;
        let fresh = self.seal(false, self.tcp_port);
        assert!(self.ws_opened(fresh).await, "fresh websocket was refused");
        self.wait(&self.tcp_hits, after + 1).await;
    }

    async fn grpc(&self, datagram: bool) {
        let port = if datagram {
            self.udp_port
        } else {
            self.tcp_port
        };
        let hits = if datagram {
            &self.udp_hits
        } else {
            &self.tcp_hits
        };
        let frame = self.seal(datagram, port);
        let before = hits.load(Ordering::SeqCst);
        assert!(
            self.grpc_opened(&frame, datagram.then_some(b"one".as_slice()))
                .await,
            "first gRPC datagram={datagram} did not reach the target"
        );
        self.wait(hits, before + 1).await;
        let after = hits.load(Ordering::SeqCst);
        assert!(
            !self
                .grpc_opened(&frame, datagram.then_some(b"replay".as_slice()))
                .await,
            "replayed gRPC datagram={datagram} was admitted"
        );
        self.stays(hits, after).await;
        let fresh = self.seal(datagram, port);
        assert!(
            self.grpc_opened(&fresh, datagram.then_some(b"two".as_slice()))
                .await,
            "fresh gRPC datagram={datagram} was refused"
        );
        self.wait(hits, after + 1).await;
    }

    async fn masque_tcp(&self) {
        let frame = self.seal(false, self.tcp_port);
        let before = self.tcp_hits.load(Ordering::SeqCst);
        assert!(
            self.masque_tcp_opened(frame.clone()).await,
            "first MASQUE TCP did not open"
        );
        self.wait(&self.tcp_hits, before + 1).await;
        let after = self.tcp_hits.load(Ordering::SeqCst);
        assert!(
            !self.masque_tcp_opened(frame).await,
            "replayed MASQUE TCP was admitted"
        );
        self.stays(&self.tcp_hits, after).await;
        let fresh = self.seal(false, self.tcp_port);
        assert!(
            self.masque_tcp_opened(fresh).await,
            "fresh MASQUE TCP was refused"
        );
        self.wait(&self.tcp_hits, after + 1).await;
    }

    async fn masque_udp(&self) {
        let frame = self.seal(false, self.udp_port);
        let before = self.udp_hits.load(Ordering::SeqCst);
        assert!(
            self.masque_udp_opened(&frame, b"\x00masque-one").await,
            "first MASQUE UDP did not reach the target"
        );
        self.wait(&self.udp_hits, before + 1).await;
        let after = self.udp_hits.load(Ordering::SeqCst);
        assert!(
            !self.masque_udp_opened(&frame, b"\x00masque-replay").await,
            "replayed MASQUE UDP was admitted"
        );
        self.stays(&self.udp_hits, after).await;
        let fresh = self.seal(false, self.udp_port);
        assert!(
            self.masque_udp_opened(&fresh, b"\x00masque-two").await,
            "fresh MASQUE UDP was refused"
        );
        self.wait(&self.udp_hits, after + 1).await;
    }

    fn seal(&self, datagram: bool, port: u16) -> Vec<u8> {
        let request = TunnelRequest {
            host: "127.0.0.1".into(),
            port,
        };
        if datagram {
            seal_tunnel_datagram_request(&request, SECRET.as_bytes()).unwrap()
        } else {
            seal_tunnel_request(&request, SECRET.as_bytes()).unwrap()
        }
    }

    async fn raw_opened(&self, frame: Vec<u8>) -> bool {
        let tcp = TcpStream::connect(self.cfg.listen.as_str()).await.unwrap();
        let mut tls = self.connector().connect(self.name(), tcp).await.unwrap();
        tls.write_all(&encode_stream_frame(&frame)).await.unwrap();
        read_sealed_status(&mut tls, SECRET.as_bytes()).await == Some(TunnelStatus::Ok)
    }

    async fn ws_opened(&self, frame: Vec<u8>) -> bool {
        let tcp = TcpStream::connect(self.cfg.listen.as_str()).await.unwrap();
        let tls = self.connector().connect(self.name(), tcp).await.unwrap();
        let request = format!("wss://localhost{}", self.cfg.transport.websocket_path)
            .into_client_request()
            .unwrap();
        let (mut socket, _) = tokio_tungstenite::client_async(request, tls)
            .await
            .expect("ws handshake");
        if socket
            .send(tokio_tungstenite::tungstenite::Message::Binary(frame))
            .await
            .is_err()
        {
            return false;
        }
        let Ok(Some(Ok(message))) =
            tokio::time::timeout(Duration::from_secs(2), socket.next()).await
        else {
            return false;
        };
        let tokio_tungstenite::tungstenite::Message::Binary(body) = message else {
            return false;
        };
        open_tunnel_response(&body, SECRET.as_bytes())
            .ok()
            .is_some_and(|response| response.status == TunnelStatus::Ok)
    }

    async fn grpc_opened(&self, frame: &[u8], payload: Option<&[u8]>) -> bool {
        let Ok(tcp) = TcpStream::connect(self.cfg.listen.as_str()).await else {
            return false;
        };
        let mut tls_config = self.client_tls();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let Ok(tls) = TlsConnector::from(Arc::new(tls_config))
            .connect(self.name(), tcp)
            .await
        else {
            return false;
        };
        let Ok((mut client, connection)) = h2::client::handshake(tls).await else {
            return false;
        };
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri(self.cfg.transport.grpc_path.as_str())
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let Ok((response, mut send)) = client.send_request(request, false) else {
            return false;
        };
        if send.send_data(grpc_frame(frame), false).is_err() {
            return false;
        }
        let Ok(Ok(response)) = tokio::time::timeout(Duration::from_secs(2), response).await else {
            return false;
        };
        if !response.status().is_success() {
            return false;
        }
        let mut body = response.into_body();
        let mut pending = Vec::new();
        let Ok(Some(opened)) = read_grpc_message(&mut body, &mut pending).await else {
            return false;
        };
        let admitted = open_tunnel_response(&opened, SECRET.as_bytes())
            .ok()
            .is_some_and(|response| response.status == TunnelStatus::Ok);
        if !admitted {
            return false;
        }
        let Some(payload) = payload else {
            return true;
        };
        let seen = self.udp_hits.load(Ordering::SeqCst);
        if send.send_data(grpc_frame(payload), false).is_err() {
            return false;
        }
        // Hold the HTTP/2 stream until the datagram is observed. Dropping it
        // first can reset the stream before the relay writes the payload.
        Self::saw_increase(&self.udp_hits, seen).await
    }

    async fn masque_tcp_opened(&self, frame: Vec<u8>) -> bool {
        let Some(mut client) = self.h3(false).await else {
            return false;
        };
        let sender = &mut client.sender;
        let Ok(mut stream) = sender
            .send_request(
                http::Request::builder()
                    .method("CONNECT")
                    .uri(format!("https://127.0.0.1:{}", self.tcp_port))
                    .body(())
                    .unwrap(),
            )
            .await
        else {
            return false;
        };
        if stream.send_data(Bytes::from(frame)).await.is_err() {
            return false;
        }
        let Ok(Ok(response)) =
            tokio::time::timeout(Duration::from_secs(2), stream.recv_response()).await
        else {
            return false;
        };
        if !response.status().is_success() {
            return false;
        }
        let Ok(Ok(Some(mut data))) =
            tokio::time::timeout(Duration::from_secs(2), stream.recv_data()).await
        else {
            return false;
        };
        let data = data.copy_to_bytes(data.remaining());
        open_tunnel_response(data.as_ref(), SECRET.as_bytes())
            .ok()
            .is_some_and(|response| response.status == TunnelStatus::Ok)
    }

    async fn masque_udp_opened(&self, frame: &[u8], datagram: &[u8]) -> bool {
        let Some(mut client) = self.h3(true).await else {
            return false;
        };
        let sender = &mut client.sender;
        let path =
            build_connect_udp_path(&self.cfg.transport.masque_path, "127.0.0.1", self.udp_port)
                .unwrap();
        let mut request = http::Request::builder()
            .method("CONNECT")
            .uri(format!("https://localhost{path}"))
            .header("capsule-protocol", "?1")
            .header(
                http::header::AUTHORIZATION,
                format!("Bearer {}", hex::encode(frame)),
            )
            .body(())
            .unwrap();
        request.extensions_mut().insert(Protocol::CONNECT_UDP);
        let Ok(mut stream) = sender.send_request(request).await else {
            return false;
        };
        if stream.finish().await.is_err() {
            return false;
        }
        let Ok(Ok(response)) =
            tokio::time::timeout(Duration::from_secs(2), stream.recv_response()).await
        else {
            return false;
        };
        if response.headers().get("capsule-protocol").is_none() {
            return false;
        }
        let seen = self.udp_hits.load(Ordering::SeqCst);
        if client
            .driver
            .get_datagram_sender(stream.id())
            .send_datagram(Bytes::copy_from_slice(datagram))
            .is_err()
        {
            return false;
        }
        // The QUIC endpoint has to stay alive until the datagram is on the wire.
        Self::saw_increase(&self.udp_hits, seen).await
    }

    async fn h3(&self, datagrams: bool) -> Option<H3Client> {
        let mut crypto = self.client_tls();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let Ok(crypto) = quinn::crypto::rustls::QuicClientConfig::try_from(crypto) else {
            return None;
        };
        let Ok(mut endpoint) = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) else {
            return None;
        };
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let Ok(connecting) = endpoint.connect(self.cfg.listen.parse().unwrap(), "localhost") else {
            return None;
        };
        let Ok(connection) = connecting.await else {
            return None;
        };
        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true);
        if datagrams {
            builder.enable_datagram(true);
        }
        let (driver, sender) = builder
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
            .await
            .ok()?;
        Some(H3Client {
            _endpoint: endpoint,
            sender,
            driver,
        })
    }

    async fn saw_increase(hits: &AtomicUsize, seen: usize) -> bool {
        let start = std::time::Instant::now();
        while hits.load(Ordering::SeqCst) == seen {
            if start.elapsed() >= Duration::from_secs(3) {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }

    fn connector(&self) -> TlsConnector {
        TlsConnector::from(Arc::new(self.client_tls()))
    }

    fn client_tls(&self) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        let pem = std::fs::read(&self.cert_path).unwrap();
        let mut reader = std::io::BufReader::new(pem.as_slice());
        for cert in CertificateDer::pem_reader_iter(&mut reader) {
            roots.add(cert.unwrap()).unwrap();
        }
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    fn name(&self) -> ServerName<'static> {
        "localhost".to_string().try_into().unwrap()
    }

    async fn wait(&self, hits: &AtomicUsize, want: usize) {
        let start = std::time::Instant::now();
        while hits.load(Ordering::SeqCst) < want {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "target observations stuck at {} want {want}",
                hits.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn stays(&self, hits: &AtomicUsize, value: usize) {
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(hits.load(Ordering::SeqCst), value);
    }
}

fn server_config(
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
) -> aegis_server::config::ServerConfig {
    let listen_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cfg = aegis_server::config::ServerConfig {
        research: None,
        listen: format!("127.0.0.1:{listen_port}"),
        cert,
        key,
        auth_token: SECRET.into(),
        legacy_auth_tokens: Vec::new(),
        process_alias: None,
        logging: Default::default(),
        fallback: "close".into(),
        limits: Default::default(),
        rate_limit: Default::default(),
        target_policy: aegis_server::config::TargetPolicyConfig {
            profile: aegis_server::config::TargetPolicyProfile::FullVpnEgress,
            allow_local_network: true,
            blocked_addresses: Vec::new(),
            allowed_ports: Vec::new(),
        },
        transport: Default::default(),
        bundle_endpoint: Default::default(),
    };
    cfg.rate_limit.enabled = false;
    cfg.limits.read_timeout_ms = 5_000;
    cfg
}

async fn spawn_tcp_counter() -> (u16, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            if listener.accept().await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (port, hits)
}

async fn spawn_udp_counter() -> (u16, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            if socket.recv(&mut buf).await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (port, hits)
}

fn grpc_frame(payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Bytes::from(out)
}

async fn read_sealed_status(
    stream: &mut (impl AsyncReadExt + Unpin),
    secret: &[u8],
) -> Option<TunnelStatus> {
    let mut head = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut head))
        .await
        .ok()?
        .ok()?;
    let len = u32::from_be_bytes(head) as usize;
    if len == 0 || len > 16 * 1024 {
        return None;
    }
    let mut body = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut body))
        .await
        .ok()?
        .ok()?;
    open_tunnel_response(&body, secret)
        .ok()
        .map(|response| response.status)
}

async fn read_grpc_message(
    recv: &mut h2::RecvStream,
    pending: &mut Vec<u8>,
) -> anyhow::Result<Option<Vec<u8>>> {
    loop {
        if pending.len() >= 5 {
            let len = u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]) as usize;
            if pending.len() >= 5 + len {
                let payload = pending[5..5 + len].to_vec();
                pending.drain(..5 + len);
                return Ok(Some(payload));
            }
        }
        let Some(chunk) = recv.data().await else {
            return Ok(None);
        };
        let chunk = chunk?;
        let len = chunk.len();
        pending.extend_from_slice(&chunk);
        recv.flow_control().release_capacity(len)?;
    }
}
