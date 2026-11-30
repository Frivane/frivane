use super::*;
fn profile() -> aegis_core::carrier_runtime::PrivacySettings {
    serde_json::from_value(serde_json::json!({"payload_bytes":2,"cadence_ms":1,"buffer_bytes":1024,"max_wire_bytes":100000,"io_timeout_ms":2000,"session_timeout_ms":10000,"max_queue_delay_ms":3000000,"liu_channel":{"class_weights":[1,3],"client_to_server_counts":[[3,1],[1,3]],"server_to_client_counts":[[3,1],[1,3]],"target_classes":[],"unmatched_traffic_class":0,"policy_ack_class":1,"distortion_microunits":125000,"optimizer_iterations":2000,"optimizer_gap_millibits":1,"optimizer_timeout_ms":3000,"buffer_bytes":1024,"wire_batch_bytes":1024,"max_wire_bytes":100000,"io_timeout_ms":2000,"session_timeout_ms":10000,"max_queue_delay_ms":3000000}})).unwrap()
}

/// A cold public-model solve on each production call, not a warm admitted stream
/// and not an installed binary. The task-local delay consumes the ORIGINAL
/// preparation clock; the solver and its two directional kernels are unchanged.
#[tokio::test]
async fn cold_liu_open_and_policy_ack_preserve_original_cutoff() {
    use aegis_core::secure_channel::registry;
    use std::time::Duration;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut s, mut server) = configs(dir.path(), &reservation.local_addr().unwrap().to_string());
    drop(reservation);
    let mut p = profile();
    p.session_timeout_ms = 1800;
    p.liu_channel.as_mut().unwrap().session_timeout_ms = 1800;
    s.relay.authenticated_shaping = Some(p.clone());
    server.transport.authenticated_shaping = Some(p);

    let now = registry::unix_now().unwrap();
    let fingerprint = server
        .transport
        .inner_tls
        .as_ref()
        .unwrap()
        .allowed_client_sha256[0]
        .clone();
    let mut snapshot = registry::DeviceRegistry::new(now, 900).unwrap();
    snapshot.devices.push(registry::DeviceRecord {
        device_id: "cold-liu-fixture".into(),
        certificate_sha256: fingerprint.clone(),
        not_after_unix_secs: now + 600,
        revoked: false,
    });
    // Durable publication is deliberately unsupported on Windows. That lane
    // must exercise explicit terminal PolicyAck refusal, not pretend acceptance.
    #[cfg(unix)]
    {
        let path = dir.path().join("registry.json");
        registry::publish_snapshot(&path, &snapshot).unwrap();
        let tls = server.transport.inner_tls.as_mut().unwrap();
        tls.allowed_client_sha256.clear();
        tls.device_registry = Some(path);
    }
    let expected = aegis_client::online_expectation::OnlineExpectation {
        certificate_sha256: fingerprint,
        not_after_unix_secs: now + 600,
        issued_generation: Some(snapshot.generation),
        snapshot_sha256: Some(hex::encode(registry::registry_digest(&snapshot).unwrap())),
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let mut serving = Driver(tokio::spawn(async move {
        aegis_server::run_server_with_shutdown(server, Some(ready_tx), async {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();
    }));
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .unwrap()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut target = Driver(tokio::spawn(async move {
        let (mut t, _) = listener.accept().await.unwrap();
        let mut request = [0; 4];
        t.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        t.write_all(b"pong").await.unwrap();
        // The request write half stays OPEN until the original session expires.
        let mut rest = Vec::new();
        let _ = t.read_to_end(&mut rest).await;
        assert!(rest.is_empty());
    }));
    let origin = tokio::time::Instant::now();
    let (mut stream, driver) = LIU_COLD_PREPARATION_DELAY
        .scope(
            Duration::from_millis(800),
            open(
                &s.relay,
                "127.0.0.1".into(),
                port,
                secure_channel::Transport::Tcp,
            ),
        )
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    // A reset at attachment would keep this read alive to at least origin+2600ms.
    let error = tokio::time::timeout_at(origin + Duration::from_millis(2200), stream.read_u8())
        .await
        .expect("cold preparation must not reset the 1800ms session cutoff")
        .expect_err("session exhaustion is terminal, not EOF");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    drop(stream);
    drop(driver);
    tokio::time::timeout(Duration::from_secs(3), &mut target.0)
        .await
        .unwrap()
        .unwrap();

    let ack = policy_ack(&s.relay, &expected).await;
    #[cfg(unix)]
    assert!(ack.unwrap() > tokio::time::Instant::now());
    #[cfg(not(unix))]
    assert!(!retryable_pre_auth_failure(&ack.unwrap_err()));

    // A preparation that exhausts the shorter session clock must refuse before
    // identity access or a socket; neither Open nor PolicyAck may rebase it.
    let unconnected = TcpListener::bind("127.0.0.1:0").await.unwrap();
    s.relay.server = unconnected.local_addr().unwrap().to_string();
    s.relay.inner_tls.as_mut().unwrap().key = dir.path().join("ABSENT-IDENTITY");
    for policy in [false, true] {
        let result = LIU_COLD_PREPARATION_DELAY
            .scope(Duration::from_millis(1900), async {
                if policy {
                    policy_ack(&s.relay, &expected).await.map(|_| ())
                } else {
                    open(
                        &s.relay,
                        "127.0.0.1".into(),
                        port,
                        secure_channel::Transport::Tcp,
                    )
                    .await
                    .map(|_| ())
                }
            })
            .await;
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("original deadline exhausted"),
            "{error:#}"
        );
        assert!(!retryable_pre_auth_failure(&error));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), unconnected.accept())
                .await
                .is_err()
        );
    }
    // Independently exhaust establishment, with a LONGER session: Open owns
    // connect_timeout_ms, while PolicyAck retains its original five seconds.
    s.relay.connect_timeout_ms = 500;
    let p = s.relay.authenticated_shaping.as_mut().unwrap();
    p.session_timeout_ms = 10_000;
    p.liu_channel.as_mut().unwrap().session_timeout_ms = 10_000;
    for policy in [false, true] {
        let delay = Duration::from_millis(if policy { 5100 } else { 600 });
        let result = LIU_COLD_PREPARATION_DELAY
            .scope(delay, async {
                if policy {
                    policy_ack(&s.relay, &expected).await.map(|_| ())
                } else {
                    open(
                        &s.relay,
                        "127.0.0.1".into(),
                        port,
                        secure_channel::Transport::Tcp,
                    )
                    .await
                    .map(|_| ())
                }
            })
            .await;
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("original deadline exhausted"),
            "{error:#}"
        );
        assert!(!retryable_pre_auth_failure(&error));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), unconnected.accept())
                .await
                .is_err()
        );
    }
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), &mut serving.0)
        .await
        .unwrap()
        .unwrap();
}
#[tokio::test]
async fn liu_shrink_support_and_unmapped_target_refuse_before_identity_or_socket() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut s, _) = configs(dir.path(), &listener.local_addr().unwrap().to_string());
    s.relay.inner_tls.as_mut().unwrap().key = dir.path().join("ABSENT-PRIVATE-IDENTITY");
    for badsupport in [false, true] {
        let mut p = profile();
        let liu = p.liu_channel.as_mut().unwrap();
        if badsupport {
            liu.class_weights = vec![3, 1];
        } else {
            liu.unmatched_traffic_class = None;
        }
        s.relay.authenticated_shaping = Some(p);
        let error = open(
            &s.relay,
            "unknown.test".into(),
            443,
            secure_channel::Transport::Tcp,
        )
        .await
        .err()
        .unwrap();
        let text = format!("{error:#}");
        assert!(
            text.contains(if badsupport {
                "physically impossible"
            } else {
                "no declared class"
            }),
            "{text}"
        );
        assert!(!retryable_pre_auth_failure(&error));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
}
#[tokio::test]
async fn liu_installed_client_actual_outer_tls_inner_device_tls_and_target_transfer() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap().to_string();
    let (mut s, mut server) = configs(dir.path(), &address);
    drop(reservation);
    s.relay.authenticated_shaping = Some(profile());
    server.transport.authenticated_shaping = Some(profile());
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let mut serving = Driver(tokio::spawn(async move {
        aegis_server::run_server_with_shutdown(server, Some(ready_tx), async {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();
    }));
    tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx)
        .await
        .unwrap()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut target = Driver(tokio::spawn(async move {
        let (mut t, _) = listener.accept().await.unwrap();
        let mut x = Vec::new();
        t.read_to_end(&mut x).await.unwrap();
        assert_eq!(x, b"installed-Liu");
        t.write_all(b"response").await.unwrap();
        t.shutdown().await.unwrap();
    }));
    let (mut stream, _h2_owner) = open(
        &s.relay,
        "127.0.0.1".into(),
        port,
        secure_channel::Transport::Tcp,
    )
    .await
    .unwrap();
    stream.write_all(b"installed-Liu").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"response");
    tokio::time::timeout(std::time::Duration::from_secs(2), &mut target.0)
        .await
        .unwrap()
        .unwrap();
    drop(stream);
    drop(_h2_owner);
    stop_tx.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), &mut serving.0)
        .await
        .unwrap()
        .unwrap();
}
