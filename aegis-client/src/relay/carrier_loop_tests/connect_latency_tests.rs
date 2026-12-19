//! Run inside a fresh Linux network namespace with 100 ms netem delay on
//! each direction of port 24433 only. SOCKS and the TLS origin stay local.
use super::*;
use crate::ingress::broker::{with_held_socks_connect, HeldSocksConnect};
use crate::relay::secure::{phase_marks, reuse_outer_scope};
use crate::socks5::{handshake, read_client_request, ClientRequest, SocksAuthCfg};

#[tokio::test]
#[ignore = "isolated netem namespace, port 24433"]
async fn socks_server_hello_latency() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg = enrolled_quic_config(&fixture);
    cfg.listen = "127.0.0.1:24433".into();
    let (address, _server) = start_server(cfg).await;
    for quic in [false, true] {
        let mut relay = client(&fixture, quic.then(failover));
        relay.server = address.to_string();
        relay.connect_timeout_ms = 10_000;
        if quic {
            h2_then_quic(&mut relay, address, address);
            relay.carrier_program.as_mut().unwrap().routes.reverse();
            set_test_network(&relay, NetworkKey::UNKNOWN);
        }
        for attempt in 1..=if quic { 3 } else { 2 } {
            if attempt == 3 {
                crate::relay::secure::test_quic(&relay)
                    .await
                    .close(0u32.into(), b"test loss");
            }
            println!("quic={quic} attempt={attempt}");
            tokio::time::timeout(
                Duration::from_secs(15),
                probe(relay.clone(), quic, attempt != 2),
            )
            .await
            .unwrap();
        }
    }
}

async fn probe(relay: RelaySettings, quic: bool, cold: bool) {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = TcpStream::connect(pair.local_addr().unwrap())
        .await
        .unwrap();
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
        )
        .unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut tls =
        rustls::ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    tls.write_tls(&mut hello).unwrap();
    let epoch = phase_marks::alloc_epoch();
    let (local, _) = pair.accept().await.unwrap();
    let start = Instant::now();
    let origin = tokio::spawn(async move {
        let (socket, _) = target.accept().await.unwrap();
        println!("target_accept={:?}", start.elapsed());
        let mut head = [0; 1];
        assert_eq!(socket.peek(&mut head).await.unwrap(), 1);
        println!("target_hello={:?}", start.elapsed());
        let _ = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(socket)
            .await;
    });
    let relay_port = relay.server.parse::<SocketAddr>().unwrap().port();
    let owner = tokio::spawn(reuse_outer_scope(phase_marks::within(
        epoch,
        serve(local, relay),
    )));
    app.write_all(&[5, 1, 2]).await.unwrap();
    assert_eq!(app.read_u16().await.unwrap(), 0x0502);
    app.write_all(&[1, 1, b'u', 1, b'p']).await.unwrap();
    assert_eq!(app.read_u16().await.unwrap(), 0x0100);
    let mut request = b"\x05\x01\x00\x03\x09127.0.0.1".to_vec();
    request.extend(port.to_be_bytes());
    app.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    app.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    let socks = start.elapsed();
    println!("socks_ok={socks:?}");
    app.write_all(&hello).await.unwrap();
    let mut head = [0; 6];
    app.read_exact(&mut head).await.unwrap();
    assert_eq!((head[0], head[5]), (22, 2));
    let elapsed = start.elapsed();
    let marks = phase_marks::take(epoch);
    println!("server_hello={elapsed:?} phases_us={marks:?}");
    let at = |name| marks.iter().find(|m| m.0 == name).map(|m| m.1);
    assert_eq!(at("quic_reused").is_some(), quic && !cold);
    assert_eq!(
        at("quic_tls").is_some(),
        quic && cold,
        "unexpected fallback"
    );
    assert_eq!(at("tcp").is_some(), cold && !quic, "unexpected H2 dial");
    if !quic {
        assert!(at("inner_tls").unwrap() - at("headers").unwrap() < 100_000);
    }
    if relay_port == 24433 {
        assert!(socks < Duration::from_millis(100));
        assert!(elapsed.as_micros() - at("open_ack").unwrap() < 100_000);
    }
    drop(app);
    origin.await.unwrap();
    owner.await.unwrap();
}

async fn serve(mut local: TcpStream, relay: RelaySettings) {
    let auth = SocksAuthCfg {
        expected_user: "u".into(),
        expected_password: "p".into(),
    };
    handshake(&mut local, Some(&auth)).await.unwrap();
    let ClientRequest::Connect(target) = read_client_request(&mut local).await.unwrap() else {
        panic!("expected CONNECT");
    };
    let gate = HeldSocksConnect::hold(
        crate::ingress::IngressResponse::Socks5,
        local.local_addr().unwrap(),
    );
    let _ = with_held_socks_connect(
        gate,
        crate::relay::run_relay_tunnel(local, &relay, target.host, target.port, None, None, None),
    )
    .await;
}

#[tokio::test]
async fn refused_target_closes_after_one_success_without_replay() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(enrolled_quic_config(&fixture)).await;
    let mut relay = client(&fixture, None);
    relay.server = address.to_string();
    let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = TcpStream::connect(pair.local_addr().unwrap())
        .await
        .unwrap();
    let (local, _) = pair.accept().await.unwrap();
    let gate = HeldSocksConnect::hold(
        crate::ingress::IngressResponse::Socks5,
        local.local_addr().unwrap(),
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let port = closed_tcp().await.port();
    let owner = with_held_socks_connect(
        gate,
        crate::relay::run_relay_tunnel(
            local,
            &relay,
            "127.0.0.1".into(),
            port,
            None,
            None,
            Some(&tx),
        ),
    );
    let application = async {
        let mut reply = [0; 10];
        app.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..2], [5, 0]);
        app.write_all(b"first").await.unwrap();
        assert_eq!(app.read(&mut reply).await.unwrap(), 0);
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        let (result, ()) = tokio::join!(owner, application);
        assert!(result.is_err());
    })
    .await
    .unwrap();
    let outcome = rx.try_recv().unwrap();
    assert_eq!(
        outcome.learning,
        crate::relay::RelayLearningDisposition::TargetRefused
    );
    assert_eq!(outcome.bytes_sent, 5);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn enrolled_quic_reuses_streams_expires_and_redials_with_token() {
    use crate::relay::secure::test_quic;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(enrolled_quic_config(&fixture)).await;
    let proxy = UdpForward::start(address).await;
    let mut relay = client(&fixture, Some(failover()));
    relay.server = proxy.address.to_string();
    h2_then_quic(&mut relay, address, proxy.address);
    relay.carrier_program.as_mut().unwrap().routes.reverse();
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let second = tokio::time::timeout(Duration::from_secs(15), async {
        probe(relay.clone(), true, true).await;
        let first = test_quic(&relay).await;
        assert_eq!(proxy.retries.load(Ordering::Relaxed), 1);
        tokio::join!(
            probe(relay.clone(), true, false),
            probe(relay.clone(), true, false)
        );
        assert_eq!(first.stable_id(), test_quic(&relay).await.stable_id());
        first.close(0u32.into(), b"test loss");
        probe(relay.clone(), true, true).await;
        let second = test_quic(&relay).await;
        assert_ne!(first.stable_id(), second.stable_id());
        assert_eq!(
            proxy.retries.load(Ordering::Relaxed),
            1,
            "NEW_TOKEN must avoid Retry"
        );
        second
    })
    .await
    .expect("loopback timed out");
    assert!(second.close_reason().is_none());
    tokio::time::pause();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    tokio::task::yield_now().await;
    assert!(second.close_reason().is_none());
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert!(matches!(
        second.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    ));
}
