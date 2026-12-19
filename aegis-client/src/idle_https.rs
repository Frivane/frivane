use super::*;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK";

async fn origin(listener: TcpListener, acceptor: TlsAcceptor) -> std::io::Result<()> {
    let (stream, _) = listener.accept().await?;
    let mut tls = acceptor.accept(stream).await?;
    let started = tokio::time::Instant::now();
    for _ in 0..2 {
        let mut bytes = [0; GET.len()];
        if let Err(e) = tls.read_exact(&mut bytes).await {
            eprintln!(
                "origin disconnected at {:?} ({:?})",
                started.elapsed(),
                e.kind()
            );
            return Err(e);
        }
        assert_eq!(bytes, GET);
        tls.write_all(RESPONSE).await?;
        tls.flush().await?;
    }
    tls.shutdown().await
}

async fn probe(addr: std::net::SocketAddr, port: u16, connector: TlsConnector, idle: Duration) {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    socket.write_all(&[5, 1, 0, 1, 127, 0, 0, 1]).await.unwrap();
    socket.write_all(&port.to_be_bytes()).await.unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    let mut tls = connector
        .connect("localhost".try_into().unwrap(), socket)
        .await
        .unwrap();
    let start = tokio::time::Instant::now();
    for delay in [Duration::ZERO, idle] {
        tokio::time::sleep(delay).await;
        eprintln!("HTTPS request at {:?}", start.elapsed());
        tls.write_all(GET).await.unwrap();
        tls.flush().await.unwrap();
        let mut response = [0; RESPONSE.len()];
        tls.read_exact(&mut response).await.unwrap();
        assert_eq!(response, RESPONSE);
        eprintln!("HTTPS 200 at {:?}", start.elapsed());
    }
}

// Reserve the fallback TCP address without serving it. Only an enrolled
// QUIC connection can deliver the first response in this case.
fn quic_route(cfg: &mut Settings, fallback: std::net::SocketAddr, udp: std::net::SocketAddr) {
    use aegis_core::carrier_program::{CarrierChannel, CarrierProgramSettings, CarrierRoute};
    let relay = &mut cfg.relay;
    relay.server = fallback.to_string();
    relay.endpoints = [fallback, udp]
        .map(|server| aegis_core::RelayEndpointSettings {
            server: server.to_string(),
            server_name: relay.server_name.clone(),
            masque_server: None,
            masque_server_name: None,
        })
        .to_vec();
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    relay.validate_inner_tls_transport().unwrap();
}

async fn run(quic: bool, idle: Duration) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (mut cfg, mut server) = crate::relay::secure_test_configs(dir.path(), "127.0.0.1:0");
    let defaults: aegis_core::secure_channel::ServerSettings =
        toml::from_str("cert='a'\nkey='b'\nclient_ca='c'").unwrap();
    server.transport.inner_tls.as_mut().unwrap().idle_timeout_ms = defaults.idle_timeout_ms;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = if quic {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp = socket.local_addr().unwrap();
        server.auth_token.clear();
        server.fallback = "close".into();
        server.transport.quic_listen = Some(udp.to_string());
        server.transport.quic_required = true;
        server.transport.secure_quic_authority =
            Some(aegis_core::carrier_program::SECURE_QUIC_AUTHORITY.into());
        quic_route(&mut cfg, fallback.local_addr().unwrap(), udp);
        server.validate_auth_tokens().unwrap();
        tokio::spawn(aegis_server::run_server_with_udp_socket_and_shutdown(
            server,
            socket,
            tx,
            std::future::pending(),
        ))
    } else {
        tokio::spawn(aegis_server::run_server_with_bound_ready_and_shutdown(
            server,
            tx,
            std::future::pending(),
        ))
    };
    let tcp = rx.await.unwrap();
    if !quic {
        cfg.relay.server = tcp.to_string();
    }
    let backend = Socks5FallbackBackend::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = backend.local_addr().unwrap();
    let client = tokio::spawn(async move {
        let intent = backend.accept().await.unwrap();
        let session = session_broker_for_mode(&cfg.mode)
            .normalize(intent)
            .await
            .unwrap();
        let runtime = RuntimeContext::from_settings(&cfg).await.unwrap();
        let result = runtime
            .handle_session(session, &cfg, sample_ingress_context())
            .await;
        eprintln!("SOCKS session ended, clean={}", result.is_ok());
    });
    let identity = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = identity.cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der());
    let accept = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let connect = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(origin(listener, TlsAcceptor::from(Arc::new(accept))));
    tokio::time::timeout(
        idle + Duration::from_secs(20),
        probe(addr, port, TlsConnector::from(Arc::new(connect)), idle),
    )
    .await
    .unwrap();
    target.await.unwrap().unwrap();
    client.abort();
    relay.abort();
}

#[tokio::test]
#[ignore = "wall clock SOCKS and enrolled gRPC regression, 16 minutes"]
async fn idle_https_reuse_h2() {
    run(false, Duration::from_secs(960)).await;
}

#[tokio::test]
#[ignore = "wall clock SOCKS and enrolled QUIC regression, 16 minutes"]
async fn idle_https_reuse_quic() {
    run(true, Duration::from_secs(960)).await;
}
