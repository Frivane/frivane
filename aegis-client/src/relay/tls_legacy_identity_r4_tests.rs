//! Separate pre-dial runtime-binding refusal from prepared-socket ALPN refusal.
use super::*;

#[tokio::test]
async fn tls_seam_actual_explicit_identity_without_runtime_refuses_before_tcp() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let settings = RelaySettings {
        server: listener.local_addr().unwrap().to_string(),
        server_name: "localhost".into(),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        browser_profile_id: Some(aegis_chrome_profile::active_browser_profile_id().into()),
        connect_timeout_ms: 3000,
        ..Default::default()
    };
    assert!(settings.browser_profile_runtime.is_none());
    let (mut local, _peer) = local_pair().await;
    let surface = policy::RelaySessionProfile::default();
    let counters = RelaySessionCounters::default();
    let error = tokio::time::timeout(
        Duration::from_secs(8),
        run_legacy_tls_tunnel(
            &mut local,
            &settings,
            &surface,
            "127.0.0.1".into(),
            9,
            None,
            &counters,
        ),
    )
    .await
    .expect("pre-dial refusal must finish")
    .expect_err("ID without runtime must not dial");
    let cause = error.downcast_ref::<std::io::Error>().expect("dial error");
    assert_eq!(cause.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        cause.to_string(),
        "browser profile has no authenticated runtime binding"
    );
    // The tunnel future has finished; no detached dial exists. Even a closed
    // connection would remain queued here. Do not wait for an impossible EOF.
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn tls_seam_actual_explicit_identity_raw_factory_sends_no_tls_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let settings = RelaySettings {
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        browser_profile_id: Some(aegis_chrome_profile::active_browser_profile_id().into()),
        ..Default::default()
    };
    // Intentionally supply the already-open socket to the lower factory. No
    // authenticated runtime is forged; geneva_outer::connect is not called.
    assert!(settings.browser_profile_runtime.is_none());
    tokio::time::timeout(Duration::from_secs(8), async {
        let capture = read_record(&listener);
        let client = async {
            let tcp = TcpStream::connect(address).await.unwrap();
            let error = tls_backend::connect_tls(
                &settings,
                tcp,
                ServerName::try_from("localhost").unwrap(),
                "localhost",
                Some(b"http/1.1"),
                true,
            )
            .await
            .err()
            .expect("explicit ID raw ALPN must refuse");
            assert_eq!(
                error.to_string(),
                "Chrome legacy TLS requires the measured HTTP ALPN offer"
            );
        };
        let (record, ()) = tokio::join!(capture, client);
        assert!(
            record.is_none(),
            "accepted socket must reach EOF before first TLS byte"
        );
    })
    .await
    .expect("factory refusal and socket EOF must finish");
}
