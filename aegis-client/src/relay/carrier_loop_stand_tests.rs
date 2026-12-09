/// Loopback setup and transfer for each carrier the client already opens.
/// Setup ends at `ready` (no application bytes). Echo is 32 bytes after
/// that. Bulk is 16 MiB on the next connection, also after its own setup.
#[tokio::test]
#[ignore = "loopback carrier throughput bench"]
async fn loopback_carrier_bench() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let ping = vec![0x11u8; 32];
    let bulk = vec![0x5Au8; BULK_BYTES];
    // `AEGIS_CARRIER_BENCH=quic` measures only the enrolled path. The loss
    // stand uses it so a run is one QUIC establishment and one 16 MiB echo.
    let quic_only = std::env::var("AEGIS_CARRIER_BENCH").as_deref() == Ok("quic");
    if quic_only && std::env::var_os("AEGIS_LOSS_ROLE").is_some() {
        loss_veth_enrolled().await;
        return;
    }
    let mut direct_sample = None;
    let mut bridge_sample = None;

    if !quic_only {
        let mut direct_cfg: aegis_server::config::ServerConfig =
            toml::from_str(&direct_config(&fixture)).unwrap();
        direct_cfg.auth_token.clear();
        let (direct_address, _direct, direct_witness) = start_watched(direct_cfg).await;
        let mut relay = client(&fixture, None);
        relay.endpoints = vec![endpoint(direct_address)];
        relay.carrier_program = Some(CarrierProgramSettings {
            routes: vec![CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        direct_sample =
            Some(measure_carrier("direct-h2", &relay, &ping, &bulk, Some(&direct_witness)).await);

        let mut bridge_cfg: aegis_server::config::ServerConfig =
            toml::from_str(&direct_config(&fixture)).unwrap();
        bridge_cfg.auth_token.clear();
        let credential = fixture.directory.path().join("bridge-credential");
        aegis_core::secret_file::write_private_new(&credential, &[b'b'; 64]).unwrap();
        let policy = aegis_core::https_bridge::ClientSettings {
            authority: "site.test".into(),
            path: "/private/stream".into(),
            enrollment_path: "/private/enroll".into(),
            credential_file: credential,
        };
        bridge_cfg.transport.https_bridge = Some(aegis_core::https_bridge::ServerSettings {
            carrier: policy.clone(),
            site_html: "<!doctype html><title>Owned site</title>".into(),
        });
        let (bridge_address, _bridge, bridge_witness) = start_watched(bridge_cfg).await;
        let mut relay = client(&fixture, None);
        relay.https_bridge = Some(policy.clone());
        relay.endpoints = vec![endpoint(bridge_address)];
        relay.carrier_program = Some(CarrierProgramSettings {
            routes: vec![CarrierRoute {
                channel: CarrierChannel::OwnHttpsBridge,
                endpoint_index: 0,
            }],
            bridge: Some(BridgeDeclaration {
                authority: policy.authority,
                path: policy.path,
                enrollment_path: policy.enrollment_path,
            }),
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        bridge_sample =
            Some(measure_carrier("own-bridge", &relay, &ping, &bulk, Some(&bridge_witness)).await);

        // The loss stand cannot meet the loopback budget, and web-response plus
        // enrolled QUIC are a different path. `AEGIS_CARRIER_BENCH=h2` stops after
        // the two TCP carriers so five runs stay about the H2 comparison.
        if std::env::var("AEGIS_CARRIER_BENCH").as_deref() == Ok("h2") {
            return;
        }
    }

    if !quic_only {
        let parked = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = FaultProxy::start(parked.local_addr().unwrap()).await;
        direct.set(Fault::ResetAfterClientHello).await;
        let mut harness = Harness::new(&fixture, 8_000).await.unwrap();
        let web = WebResponseSettings {
            tcp_rotation: Default::default(),
            authority: "site.test".into(),
            descriptor_path: "/private/descriptor".into(),
            allowed_ingress_ips: vec!["127.0.0.1".parse().unwrap()],
            credential_file: fixture.admission_file.clone(),
        };
        let mut relay = client(&fixture, Some(bench_failover()));
        relay.web_response = Some(web.clone());
        relay.endpoints = vec![endpoint(direct.address()), endpoint(harness.bootstrap())];
        relay.carrier_program = Some(CarrierProgramSettings {
            routes: vec![
                CarrierRoute {
                    channel: CarrierChannel::DirectH2,
                    endpoint_index: 0,
                },
                CarrierRoute {
                    channel: CarrierChannel::WebResponse,
                    endpoint_index: 1,
                },
            ],
            bridge: None,
            web_response: Some(WebResponseDeclaration {
                fetch_post: None,
                authority: web.authority,
                descriptor_path: web.descriptor_path,
                allowed_ingress_ips: web.allowed_ingress_ips,
            }),
            ech_scope: None,
            fronted_ech_authority: None,
        });
        prime_fallback(&relay).await;
        measure_carrier("web-response", &relay, &ping, &bulk, None).await;
        harness.finish().await.unwrap();
    }

    let mut quic_cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    quic_cfg.auth_token.clear();
    quic_cfg.transport.quic_required = true;
    quic_cfg.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    // The inner handshake can run to Chrome's 30s ceiling while the relay
    // keeps sending or acknowledging. The fixture's 3s server timer, and the
    // 5s admission deadline measured from QUIC accept, would still abort that
    // handshake under loss.
    quic_cfg.limits.read_timeout_ms = 30_000;
    quic_cfg.limits.write_timeout_ms = 30_000;
    if let Some(inner) = quic_cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 30_000;
        inner.idle_timeout_ms = 60_000;
    }
    let (quic_address, _quic) = start_server(quic_cfg).await;
    let parked = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct = FaultProxy::start(parked.local_addr().unwrap()).await;
    direct.set(Fault::ResetAfterClientHello).await;
    let mut relay = client(&fixture, Some(bench_failover()));
    relay.endpoints = vec![endpoint(direct.address()), endpoint(quic_address)];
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
    prime_fallback(&relay).await;
    measure_carrier("enrolled-quic", &relay, &ping, &bulk, None).await;
    if let (Some(direct_sample), Some(bridge_sample)) = (&direct_sample, &bridge_sample) {
        require_loopback_budget("direct-h2", direct_sample);
        require_loopback_budget("own-bridge", bridge_sample);
    }
}

fn report_baseline(name: &str, elapsed: Duration) {
    let bytes_per_sec = (BULK_BYTES as u128) * 1_000_000 / elapsed.as_micros().max(1);
    println!(
        "carrier={name} kind=bulk bytes={BULK_BYTES} elapsed_us={} bytes_per_sec={bytes_per_sec}",
        elapsed.as_micros(),
    );
}

async fn bare_tcp_echo(payload: &[u8]) {
    let cc = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .unwrap_or_else(|_| "unavailable".into());
    println!("carrier=bare-tcp congestion_control={}", cc.trim());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let expected = payload.len();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut received = vec![0u8; expected];
        socket.read_exact(&mut received).await.unwrap();
        socket.write_all(&received).await.unwrap();
    });
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.set_nodelay(true).unwrap();
    let started = Instant::now();
    socket.write_all(payload).await.unwrap();
    let mut received = vec![0u8; payload.len()];
    socket.read_exact(&mut received).await.unwrap();
    report_baseline("bare-tcp", started.elapsed());
    assert_eq!(received, payload);
    server.await.unwrap();
}

async fn bare_quinn_echo(payload: &[u8]) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"bare".to_vec()];
    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    // The enrolled server keeps Quinn's default congestion controller and
    // receive windows. Only the client installs the Chrome flow-control limits.
    server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server_endpoint.local_addr().unwrap();
    let expected = payload.len();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let mut received = vec![0u8; expected];
        recv.read_exact(&mut received).await.unwrap();
        send.write_all(&received).await.unwrap();
        send.finish().unwrap();
        // Dropping the endpoint before the peer ACKs the FIN aborts the echo.
        let _ = send.stopped().await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"bare".to_vec()];
    let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    let transport =
        super::masque::masque_transport_config(&RelaySettings::default(), None).unwrap();
    client_config.transport_config(transport);
    let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_endpoint.set_default_client_config(client_config);
    println!(
        "carrier=bare-quinn client_transport=masque_transport_config server_transport=quinn-default"
    );
    let connection = client_endpoint
        .connect(address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let started = Instant::now();
    send.write_all(payload).await.unwrap();
    send.finish().unwrap();
    let mut received = vec![0u8; payload.len()];
    recv.read_exact(&mut received).await.unwrap();
    report_baseline("bare-quinn", started.elapsed());
    assert_eq!(received, payload);
    server.await.unwrap();
    client_endpoint.close(quinn::VarInt::from_u32(0), b"baseline done");
}

/// Host TCP and a Quinn connection with the same transport config the enrolled
/// carrier uses. The loss stand runs this beside the enrolled bulk sample.
#[tokio::test]
#[ignore = "loss-stand baseline: bare TCP and bare quinn"]
async fn loss_stand_baselines() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if std::env::var_os("AEGIS_LOSS_ROLE").is_some() {
        loss_veth_baselines().await;
        return;
    }
    let payload = vec![0x5Au8; BULK_BYTES];
    bare_tcp_echo(&payload).await;
    bare_quinn_echo(&payload).await;
}

const LOSS_SERVER_IP: &str = "10.0.0.1";
const LOSS_CLIENT_IP: &str = "10.0.0.2";

fn loss_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("AEGIS_LOSS_DIR").expect("AEGIS_LOSS_DIR"))
}

fn loss_runs() -> usize {
    std::env::var("AEGIS_LOSS_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|runs| *runs > 0)
        .unwrap_or(1)
}

fn loss_write(name: &str, bytes: &[u8]) {
    let path = loss_dir().join(name);
    std::fs::write(&path, bytes).unwrap();
}

fn loss_wait_file(name: &str) -> Vec<u8> {
    let path = loss_dir().join(name);
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Ok(bytes) = std::fs::read(&path) {
            if !bytes.is_empty() {
                return bytes;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("loss stand did not publish {name}");
}

const LOSS_CLIENT_DONE: &str = "client-done";
/// The client read budget is 180s and the session join is 30s. The wait
/// starts after echo shutdown, so it only covers the unread tail.
const LOSS_CLIENT_DONE_WAIT: Duration = Duration::from_secs(210);

async fn loss_wait_client_done() {
    let path = loss_dir().join(LOSS_CLIENT_DONE);
    let deadline = Instant::now() + LOSS_CLIENT_DONE_WAIT;
    loop {
        if let Ok(bytes) = tokio::fs::read(&path).await {
            if !bytes.is_empty() {
                return;
            }
        }
        if Instant::now() >= deadline {
            panic!("loss stand did not publish {LOSS_CLIENT_DONE}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Bare TCP and bare Quinn across the stand's veth. The server namespace
/// binds 10.0.0.1. The client namespace binds 10.0.0.2. One process cannot
/// be in both namespaces, so the stand runs this test twice.
async fn loss_veth_baselines() {
    match std::env::var("AEGIS_LOSS_ROLE").unwrap().as_str() {
        "server" => loss_baseline_server().await,
        "client" => loss_baseline_client().await,
        other => panic!("AEGIS_LOSS_ROLE must be server or client, got {other}"),
    }
}

async fn loss_baseline_server() {
    let tcp = TcpListener::bind(format!("{LOSS_SERVER_IP}:0"))
        .await
        .unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    loss_write("quinn.der", cert.der().as_ref());
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"bare".to_vec()];
    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let quinn = quinn::Endpoint::server(
        server_config,
        format!("{LOSS_SERVER_IP}:0").parse().unwrap(),
    )
    .unwrap();
    let quinn_port = quinn.local_addr().unwrap().port();
    loss_write(
        "baseline",
        format!("tcp {tcp_port}\nquinn {quinn_port}\n").as_bytes(),
    );
    let runs = loss_runs();
    let tcp_task = tokio::spawn(async move {
        for _ in 0..runs {
            let (mut socket, _) = tcp.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut received = vec![0u8; BULK_BYTES];
            socket.read_exact(&mut received).await.unwrap();
            socket.write_all(&received).await.unwrap();
        }
    });
    let quinn_task = tokio::spawn(async move {
        for _ in 0..runs {
            let incoming = quinn.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let mut received = vec![0u8; BULK_BYTES];
            recv.read_exact(&mut received).await.unwrap();
            send.write_all(&received).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        }
    });
    tcp_task.await.unwrap();
    quinn_task.await.unwrap();
}

async fn loss_baseline_client() {
    let text = String::from_utf8(loss_wait_file("baseline")).unwrap();
    let mut tcp_port = None;
    let mut quinn_port = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("tcp"), Some(port)) => tcp_port = port.parse().ok(),
            (Some("quinn"), Some(port)) => quinn_port = port.parse().ok(),
            _ => {}
        }
    }
    let tcp_port: u16 = tcp_port.expect("tcp port");
    let quinn_port: u16 = quinn_port.expect("quinn port");
    let payload = vec![0x5Au8; BULK_BYTES];
    let cc = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .unwrap_or_else(|_| "unavailable".into());
    println!("carrier=bare-tcp congestion_control={}", cc.trim());
    for _ in 0..loss_runs() {
        let local: SocketAddr = format!("{LOSS_CLIENT_IP}:0").parse().unwrap();
        let remote: SocketAddr = format!("{LOSS_SERVER_IP}:{tcp_port}").parse().unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(local).unwrap();
        let mut stream = socket.connect(remote).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let started = Instant::now();
        stream.write_all(&payload).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        report_baseline("bare-tcp", started.elapsed());
        assert_eq!(received, payload);
    }
    let cert = rustls::pki_types::CertificateDer::from(loss_wait_file("quinn.der"));
    for _ in 0..loss_runs() {
        loss_quinn_client(&payload, quinn_port, &cert).await;
    }
}

async fn loss_quinn_client(
    payload: &[u8],
    port: u16,
    cert: &rustls::pki_types::CertificateDer<'static>,
) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"bare".to_vec()];
    let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    let transport =
        super::masque::masque_transport_config(&RelaySettings::default(), None).unwrap();
    client_config.transport_config(transport);
    let local: SocketAddr = format!("{LOSS_CLIENT_IP}:0").parse().unwrap();
    let mut endpoint = quinn::Endpoint::client(local).unwrap();
    endpoint.set_default_client_config(client_config);
    let remote: SocketAddr = format!("{LOSS_SERVER_IP}:{port}").parse().unwrap();
    let connection = endpoint
        .connect(remote, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let started = Instant::now();
    send.write_all(payload).await.unwrap();
    send.finish().unwrap();
    let mut received = vec![0u8; payload.len()];
    recv.read_exact(&mut received).await.unwrap();
    report_baseline("bare-quinn", started.elapsed());
    assert_eq!(received, payload);
    endpoint.close(quinn::VarInt::from_u32(0), b"baseline done");
}

async fn loss_veth_enrolled() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    match std::env::var("AEGIS_LOSS_ROLE").unwrap().as_str() {
        "server" => loss_enrolled_server().await,
        "client" => loss_enrolled_client().await,
        other => panic!("AEGIS_LOSS_ROLE must be server or client, got {other}"),
    }
}

/// Echo `rounds` times: read until the client half-closes, write those bytes
/// back, shut the write side. `release` completes when the client has read
/// the reply. Returning at shutdown drops the enrolled server before that read.
async fn echo_rounds_until_released(
    echo: TcpListener,
    rounds: usize,
    release: impl std::future::Future<Output = ()> + Send,
) {
    for _ in 0..rounds {
        let (mut socket, _) = echo.accept().await.expect("loss echo accept");
        socket.set_nodelay(true).expect("loss echo nodelay");
        let mut received = Vec::new();
        socket
            .read_to_end(&mut received)
            .await
            .expect("loss echo read");
        socket.write_all(&received).await.expect("loss echo write");
        socket.shutdown().await.expect("loss echo shutdown");
    }
    release.await;
}

/// The loss stand must still be holding the enrolled server after the echo
/// target shuts its write side. The client has not read the reply yet.
#[tokio::test]
async fn loss_stand_echo_shutdown_does_not_release_the_enrolled_server() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(echo_rounds_until_released(echo, 1, async move {
        let _ = release_rx.await;
    }));
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(b"echo-body").await.unwrap();
    client.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !served.is_finished(),
        "echo shutdown released the enrolled server before the client read"
    );
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"echo-body");
    let _ = release_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), served)
        .await
        .expect("echo rounds did not finish after the client read")
        .unwrap();
}

async fn loss_enrolled_server() {
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg = enrolled_quic_config(&fixture);
    cfg.listen = format!("{LOSS_SERVER_IP}:0");
    cfg.limits.read_timeout_ms = 60_000;
    cfg.limits.write_timeout_ms = 60_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 30_000;
        inner.idle_timeout_ms = 60_000;
    }
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let _ = std::fs::remove_file(loss_dir().join(LOSS_CLIENT_DONE));
    let (address, server) = start_server(cfg).await;
    loss_write(
        "enrolled",
        format!(
            "quic {}\necho {}\nouter_ca {}\nclient_ca {}\nclient_cert {}\nclient_key {}\n",
            address,
            echo_port,
            fixture.outer_ca.display(),
            fixture.client.server_ca.display(),
            fixture.client.cert.display(),
            fixture.client.key.display(),
        )
        .as_bytes(),
    );
    // Two accepts per run: the 32-byte echo, then the 16 MiB bulk.
    // Echo shutdown only means the target wrote the reply into the relay.
    // The enrolled server stays up until the client has read that reply.
    echo_rounds_until_released(echo, loss_runs() * 2, loss_wait_client_done()).await;
    drop(server);
    drop(fixture);
}

async fn loss_enrolled_client() {
    let text = String::from_utf8(loss_wait_file("enrolled")).unwrap();
    let mut fields = std::collections::HashMap::<String, String>::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(' ') {
            fields.insert(key.to_owned(), value.to_owned());
        }
    }
    let quic: SocketAddr = fields["quic"].parse().unwrap();
    let echo_port: u16 = fields["echo"].parse().unwrap();
    let mut relay = RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "site.test".into(),
        auth_token: String::new(),
        ca_cert: Some(std::path::PathBuf::from(&fields["outer_ca"])),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
        tls_backend: RelayTlsBackend::Rustls,
        connect_timeout_ms: 5_000,
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "inner.test".into(),
            server_ca: std::path::PathBuf::from(&fields["client_ca"]),
            cert: std::path::PathBuf::from(&fields["client_cert"]),
            key: std::path::PathBuf::from(&fields["client_key"]),
        }),
        ..RelaySettings::default()
    };
    let refused = closed_tcp().await;
    h2_then_quic(&mut relay, refused, quic);
    let ping = vec![0x11u8; 32];
    let bulk = vec![0x5Au8; BULK_BYTES];
    for _ in 0..loss_runs() {
        loss_measure(&relay, &ping, echo_port).await;
        let sample = loss_measure(&relay, &bulk, echo_port).await;
        report_carrier("enrolled-quic", "bulk", bulk.len(), sample);
    }
    loss_write(LOSS_CLIENT_DONE, b"read");
}

async fn loss_measure(relay: &RelaySettings, payload: &[u8], echo_port: u16) -> Duration {
    let (mut app, local) = {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        app.set_nodelay(true).unwrap();
        let (local, _) = pair.accept().await.unwrap();
        (app, local)
    };
    super::secure::phase_marks::clear();
    let settings = relay.clone();
    let opened = Instant::now();
    let session = tokio::spawn(async move {
        super::run_relay_tunnel(
            local,
            &settings,
            "127.0.0.1".into(),
            echo_port,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    });
    loop {
        if super::secure::phase_marks::marks()
            .iter()
            .any(|(phase, _)| *phase == "ready")
        {
            break;
        }
        if opened.elapsed() > Duration::from_secs(30) {
            panic!(
                "loss-stand setup did not finish: {:?}",
                super::secure::phase_marks::marks()
            );
        }
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    let setup = opened.elapsed();
    report_carrier("enrolled-quic", "setup", 0, setup);
    let started = Instant::now();
    app.write_all(payload).await.unwrap();
    app.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(180), app.read_to_end(&mut received))
        .await
        .expect("loss-stand echo")
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(received, payload);
    tokio::time::timeout(Duration::from_secs(30), session)
        .await
        .expect("loss-stand session")
        .unwrap();
    elapsed
}
