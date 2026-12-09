use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn held_quic_crypto_refuses_missing_or_changed_credentials_before_io() {
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
    let ca = cert.cert.pem();
    let key = cert.key_pair.serialize_pem();
    assert!(PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), key.as_bytes()).is_ok());
    assert!(PreparedQuicClient::from_held(b"", ca.as_bytes(), key.as_bytes()).is_err());
    assert!(PreparedQuicClient::from_held(b"not a CA", ca.as_bytes(), key.as_bytes()).is_err());
    assert!(PreparedQuicClient::from_held(ca.as_bytes(), b"not a cert", key.as_bytes()).is_err());
    assert!(PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), b"not a key").is_err());
    assert!(PreparedQuicClient::from_held(
        &vec![b'X'; MAX_HELD_PEM + 1],
        ca.as_bytes(),
        key.as_bytes()
    )
    .is_err());
}

#[test]
fn held_quic_keeps_signed_dns_and_ip_identities_distinct() {
    let cert =
        rcgen::generate_simple_self_signed(vec!["relay.test".into(), "192.0.2.11".into()]).unwrap();
    let ca = cert.cert.pem();
    let key = cert.key_pair.serialize_pem();
    let prepared =
        PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), key.as_bytes()).unwrap();
    for (name, send_sni) in [("relay.test", true), ("192.0.2.11", false)] {
        let authority =
            crate::relay_endpoint_policy::transport_authority_for_host(name, "QUIC SNI").unwrap();
        assert_eq!(authority.send_sni, send_sni);
        assert_eq!(prepared.fresh_tls_config(&authority).enable_sni, send_sni);
        assert!(prepared.fresh_config(&authority).is_ok());
    }
    assert!(crate::relay_endpoint_policy::transport_authority_for_host(
        "invalid TLS name with space",
        "QUIC SNI"
    )
    .is_err());
}

#[tokio::test]
async fn scoped_reactor_cancels_and_keeps_filter_anchor_until_actual_drop() {
    let anchor_dropped = Arc::new(AtomicBool::new(false));
    let task_dropped = Arc::new(AtomicBool::new(false));
    let anchor: Arc<dyn Send + Sync> = Arc::new(DropFlag(anchor_dropped.clone()));
    let (closing, _) = watch::channel(false);
    let scope = ScopedRuntime(Arc::new(ScopeInner {
        _anchor: anchor,
        closing,
    }));
    let owner = ReactorOwner(scope.0.clone());
    let marker = DropFlag(task_dropped.clone());
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    quinn::Runtime::spawn(
        &scope,
        Box::pin(async move {
            let _marker = marker;
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        }),
    );
    ready_rx.await.unwrap();
    drop(owner);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !task_dropped.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!anchor_dropped.load(Ordering::SeqCst));
    drop(scope);
    assert!(anchor_dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn held_quic_refuses_bad_peer_before_network_io() {
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
    let ca = cert.cert.pem();
    let key = cert.key_pair.serialize_pem();
    let prepared =
        PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), key.as_bytes()).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let anchor: Arc<dyn Send + Sync> = Arc::new(());
    let bad_peer = prepared
        .connect(
            "127.0.0.1:0".parse().unwrap(),
            "relay.test",
            socket,
            Duration::from_secs(1),
            anchor.clone(),
        )
        .await
        .err()
        .unwrap();
    assert!(bad_peer.to_string().contains("peer or deadline refused"));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let bad_name = prepared
        .connect(
            "127.0.0.1:443".parse().unwrap(),
            "invalid TLS name with space",
            socket,
            Duration::from_secs(1),
            anchor,
        )
        .await
        .err()
        .unwrap();
    assert!(bad_name.to_string().contains("invalid QUIC SNI"));
}

#[tokio::test]
async fn prefirst_poll_cancel_drops_reactor_without_running_it() {
    let anchor_dropped = Arc::new(AtomicBool::new(false));
    let task_dropped = Arc::new(AtomicBool::new(false));
    let polled = Arc::new(AtomicBool::new(false));
    let anchor: Arc<dyn Send + Sync> = Arc::new(DropFlag(anchor_dropped.clone()));
    let (closing, _) = watch::channel(false);
    let scope = ScopedRuntime(Arc::new(ScopeInner {
        _anchor: anchor,
        closing,
    }));
    let owner = ReactorOwner(scope.0.clone());
    drop(owner);
    let marker = DropFlag(task_dropped.clone());
    let seen = polled.clone();
    quinn::Runtime::spawn(
        &scope,
        Box::pin(async move {
            let _marker = marker;
            seen.store(true, Ordering::SeqCst);
        }),
    );
    drop(scope);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !anchor_dropped.load(Ordering::SeqCst) || !task_dropped.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!polled.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_reactor_destructor_retains_filter_anchor() {
    struct SlowDrop {
        started: Arc<AtomicBool>,
        finished: Arc<AtomicBool>,
        anchor_dropped: Arc<AtomicBool>,
    }
    impl Drop for SlowDrop {
        fn drop(&mut self) {
            self.started.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(80));
            assert!(!self.anchor_dropped.load(Ordering::SeqCst));
            self.finished.store(true, Ordering::SeqCst);
        }
    }
    let anchor_dropped = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let anchor: Arc<dyn Send + Sync> = Arc::new(DropFlag(anchor_dropped.clone()));
    let (closing, _) = watch::channel(false);
    let scope = ScopedRuntime(Arc::new(ScopeInner {
        _anchor: anchor,
        closing,
    }));
    let owner = ReactorOwner(scope.0.clone());
    let marker = SlowDrop {
        started: started.clone(),
        finished: finished.clone(),
        anchor_dropped: anchor_dropped.clone(),
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    quinn::Runtime::spawn(
        &scope,
        Box::pin(async move {
            let _marker = marker;
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        }),
    );
    ready_rx.await.unwrap();
    drop(owner);
    drop(scope);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !started.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!anchor_dropped.load(Ordering::SeqCst));
    tokio::time::timeout(Duration::from_secs(1), async {
        while !finished.load(Ordering::SeqCst) || !anchor_dropped.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn preauth_classifier_has_exact_transport_allowlist() {
    assert_eq!(
        pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Deadline)),
        Some(true)
    );
    assert_eq!(
        pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Connection(
            quinn::ConnectionError::TimedOut
        ))),
        Some(true),
    );
    for error in [
        quinn::ConnectionError::Reset,
        quinn::ConnectionError::VersionMismatch,
    ] {
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Connection(
                error
            ))),
            Some(false)
        );
    }
    assert_eq!(
        pre_auth_transport_failure(&anyhow::Error::new(quinn::ConnectionError::TimedOut)),
        None
    );
    assert_eq!(
        pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Connection(
            quinn::ConnectionError::LocallyClosed
        ))),
        None
    );
    assert_eq!(
        pre_auth_transport_failure(&anyhow::Error::new(rustls::Error::General(
            "auth refused".into()
        ))),
        None
    );
    assert_eq!(
        pre_auth_transport_failure(&anyhow::Error::new(io::Error::from(
            io::ErrorKind::ConnectionRefused
        ))),
        None
    );
    assert_eq!(
        pre_auth_transport_failure(&anyhow::Error::new(io::Error::from(
            io::ErrorKind::TimedOut
        ))),
        None
    );
    assert_eq!(
        pre_auth_transport_failure(&anyhow::anyhow!("H3 application refused")),
        None
    );
}

#[tokio::test]
async fn preauth_classifier_rejects_unmarked_h3_response_deadline() {
    let elapsed = tokio::time::timeout(Duration::from_millis(1), std::future::pending::<()>())
        .await
        .err()
        .unwrap();
    assert_eq!(pre_auth_transport_failure(&elapsed.into()), None);
}

#[test]
fn endpoint_recipe_selects_measured_flags_and_refuses_missing_identity() {
    let stable = enrolled_quic_endpoint_config_for_selection(Some(
        aegis_chrome_profile::active_browser_profile_id(),
    ))
    .expect("stable selected endpoint");
    assert!(format!("{stable:?}").contains("grease_quic_bit: false"));
    assert!(enrolled_quic_endpoint_config_for_selection(Some("chrome-999-unknown")).is_err());

    let mut synthetic = aegis_chrome_profile::chrome_stable().clone();
    synthetic.quic.transport.grease_quic_bit = Some(true);
    synthetic.quic.transport.source_connection_id_length = Some(8);
    let alternate = enrolled_quic_endpoint_config_for_profile(&synthetic)
        .expect("synthetic complete endpoint recipe");
    assert!(format!("{alternate:?}").contains("grease_quic_bit: true"));
    let mut cid = MeasuredConnectionIdGenerator { len: 8 };
    assert_eq!(
        quinn::ConnectionIdGenerator::generate_cid(&mut cid).len(),
        8
    );

    synthetic.quic.transport.version_information = None;
    assert!(enrolled_quic_endpoint_config_for_profile(&synthetic).is_err());
}

#[cfg(feature = "chrome-like-quic")]
#[test]
fn held_signed_chrome_id_refuses_before_credentials_or_socket() {
    let error = PreparedQuicClient::from_held_for_backend_selection(
        &[],
        &[],
        &[],
        aegis_core::RelayTlsBackend::ChromeLikeExperimental,
        Some("chrome-999-unknown"),
    )
    .err()
    .expect("unknown browser ID refusal");
    assert!(
        error
            .to_string()
            .contains("unsupported browser profile identity"),
        "{error}"
    );

    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
    let ca = cert.cert.pem();
    let key = cert.key_pair.serialize_pem();
    let selected = aegis_chrome_profile::active_browser_profile_id();
    let prepared = PreparedQuicClient::from_held_for_backend_selection(
        ca.as_bytes(),
        ca.as_bytes(),
        key.as_bytes(),
        aegis_core::RelayTlsBackend::ChromeLikeExperimental,
        Some(selected),
    )
    .expect("one signed Chrome 157 identity for TLS and endpoint");
    assert_eq!(prepared.selected_id.as_deref(), Some(selected));
    assert!(prepared.chrome.as_ref().unwrap().config(true).is_ok());
    assert!(enrolled_quic_endpoint_config_for_selection(prepared.selected_id.as_deref()).is_ok());
}

/// Packets after the ClientHello keep the fixed bit when the peer, like
/// Chrome 157, did not send `0x2ab2`. A copy of a real peer datagram with
/// that bit cleared never reaches the connection.
#[tokio::test]
async fn later_packets_keep_the_fixed_bit_and_a_cleared_bit_is_dropped() {
    use std::sync::atomic::AtomicU64;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let rendered = format!("{:?}", enrolled_quic_endpoint_config());
    assert!(rendered.contains("grease_quic_bit: false"), "{rendered}");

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
    server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let mut peer_config = quinn::EndpointConfig::default();
    peer_config.grease_quic_bit(false);
    let server_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr = server_socket.local_addr().unwrap();
    let server_endpoint = quinn::Endpoint::new(
        peer_config,
        Some(server_config),
        server_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.expect("server accept");
        let connection = incoming.await.expect("server handshake");
        let (mut send, mut recv) = connection.accept_bi().await.expect("server stream");
        let mut byte = [0u8; 1];
        recv.read_exact(&mut byte).await.expect("server read");
        send.write_all(&byte).await.expect("server write");
        send.finish().expect("server finish");
        let _ = send.stopped().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let proxy = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("proxy"),
    );
    let proxy_addr = proxy.local_addr().unwrap();
    let client_datagrams = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let last_from_peer = Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    let client_addr = Arc::new(std::sync::Mutex::new(None::<std::net::SocketAddr>));
    let forward = Arc::new(AtomicBool::new(true));
    let forwarded_to_client = Arc::new(AtomicU64::new(0));
    let proxy_task = {
        let proxy = Arc::clone(&proxy);
        let client_datagrams = Arc::clone(&client_datagrams);
        let last_from_peer = Arc::clone(&last_from_peer);
        let client_addr = Arc::clone(&client_addr);
        let forward = Arc::clone(&forward);
        let forwarded_to_client = Arc::clone(&forwarded_to_client);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while forward.load(Ordering::Relaxed) {
                let received =
                    tokio::time::timeout(Duration::from_millis(50), proxy.recv_from(&mut buf))
                        .await;
                let Ok(Ok((len, from))) = received else {
                    continue;
                };
                let packet = buf[..len].to_vec();
                if from == server_addr {
                    *last_from_peer.lock().expect("peer packet") = Some(packet.clone());
                    let dest = *client_addr.lock().expect("client addr");
                    if let Some(dest) = dest {
                        proxy
                            .send_to(&packet, dest)
                            .await
                            .expect("forward to client");
                        forwarded_to_client.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    *client_addr.lock().expect("client addr") = Some(from);
                    client_datagrams
                        .lock()
                        .expect("client datagrams")
                        .push(packet.clone());
                    proxy
                        .send_to(&packet, server_addr)
                        .await
                        .expect("forward to server");
                }
            }
        })
    };

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"bare".to_vec()];
    let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    let client_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut client_endpoint = quinn::Endpoint::new(
        enrolled_quic_endpoint_config(),
        None,
        client_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    client_endpoint.set_default_client_config(client_config);
    let connection = tokio::time::timeout(
        Duration::from_secs(5),
        client_endpoint
            .connect(proxy_addr, "localhost")
            .expect("start connect"),
    )
    .await
    .expect("connect deadline")
    .expect("client handshake");
    let (mut send, mut recv) = connection.open_bi().await.expect("client stream");
    send.write_all(b"q").await.expect("client write");
    send.finish().expect("client finish");
    let mut echoed = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut echoed))
        .await
        .expect("echo deadline")
        .expect("echo");
    assert_eq!(echoed, *b"q");

    let recorded = client_datagrams.lock().expect("client datagrams").clone();
    let mut saw_initial = false;
    let mut saw_handshake = false;
    let mut saw_short = false;
    assert!(!recorded.is_empty(), "client sent no datagrams");
    for datagram in &recorded {
        for (kind, first) in quic_packet_headers(datagram) {
            assert_ne!(
                first & 0x40,
                0,
                "fixed bit clear on a {kind} packet: {first:#04x}"
            );
            match kind {
                "initial" => saw_initial = true,
                "handshake" => saw_handshake = true,
                "short" => saw_short = true,
                _ => {}
            }
        }
    }
    assert!(
        saw_initial && saw_handshake && saw_short,
        "expected Initial, Handshake and a short header, got initial={saw_initial} handshake={saw_handshake} short={saw_short}"
    );
    let mut saw_initial_scid = false;
    for datagram in &recorded {
        if let Some(scid_len) = initial_scid_len(datagram) {
            saw_initial_scid = true;
            assert_eq!(
                scid_len, 0,
                "Chrome's completed H3 fetch uses a zero-length client source connection ID"
            );
        }
    }
    assert!(
        saw_initial_scid,
        "no Initial source connection ID was parsed"
    );

    forward.store(false, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(1), proxy_task)
        .await
        .expect("proxy stop deadline")
        .expect("proxy task");
    // Stopping the forwarder does not drain the client's UDP receive queue.
    // In particular, macOS may still have a forwarded PMTU probe pending.
    // Account for every forwarded datagram before attributing any change
    // in connection stats to our injection. No more forwarding can occur.
    let forwarded = forwarded_to_client.load(Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(5), async {
        while connection.stats().udp_rx.datagrams < forwarded {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("drain forwarded peer datagrams");
    let before = connection.stats().udp_rx.datagrams;
    assert_eq!(before, forwarded, "account for every peer datagram");
    let original = last_from_peer
        .lock()
        .expect("peer packet")
        .clone()
        .expect("peer datagram");
    assert_eq!(
        quic_packet_headers(&original),
        vec![("short", original[0])],
        "inject one 1-RTT packet, not a coalesced handshake datagram"
    );
    assert_ne!(
        original[0] & 0x40,
        0,
        "peer datagram had no fixed bit to clear"
    );
    let mut cleared = original.clone();
    cleared[0] ^= 0x40;
    let dest = client_addr
        .lock()
        .expect("client addr")
        .expect("client address");
    proxy.send_to(&cleared, dest).await.expect("inject");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        connection.stats().udp_rx.datagrams,
        before,
        "a datagram with the fixed bit clear reached the connection"
    );
    // A replay is sufficient: udp_rx counts datagrams delivered to the
    // connection before duplicate-packet rejection. This positive control
    // proves the same socket/address/CID still route to this connection;
    // the negative assertion must not pass merely because delivery broke.
    proxy
        .send_to(&original, dest)
        .await
        .expect("inject control");
    tokio::time::timeout(Duration::from_secs(5), async {
        while connection.stats().udp_rx.datagrams == before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("unchanged datagram reaches the connection");
    assert_eq!(connection.stats().udp_rx.datagrams, before + 1);
    assert!(connection.close_reason().is_none());
    server.abort();
    client_endpoint.close(quinn::VarInt::from_u32(0), b"done");
}
