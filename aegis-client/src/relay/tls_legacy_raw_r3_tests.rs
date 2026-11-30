//! Exercise the actual framed LegacyTls path, not connect_tls(..., None).
use super::*;

#[path = "tls_legacy_identity_r4_tests.rs"]
mod identity_r4;

async fn legacy_flight() -> Option<Vec<u8>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, cert.cert.pem()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let settings = RelaySettings {
        server: listener.local_addr().unwrap().to_string(),
        server_name: "localhost".into(),
        ca_cert: Some(ca),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        connect_timeout_ms: 3000,
        ..Default::default()
    };
    assert!(settings.browser_profile_id.is_none());
    assert!(settings.browser_profile_runtime.is_none());
    let surface = policy::RelaySessionProfile::default();
    assert_eq!(
        checked_legacy_tls_wire_alpn(&surface, aegis_chrome_profile::chrome_stable(), false,)
            .unwrap(),
        Some(&b"http/1.1"[..])
    );
    tokio::time::timeout(Duration::from_secs(8), async {
        let capture = read_record(&listener);
        let client = async {
            let (mut local, _peer) = local_pair().await;
            let counters = RelaySessionCounters::default();
            run_legacy_tls_tunnel(
                &mut local,
                &settings,
                &surface,
                "127.0.0.1".into(),
                9,
                None,
                &counters,
            )
            .await
            .expect_err("first-flight sink cannot complete the tunnel");
        };
        let (record, ()) = tokio::join!(capture, client);
        record
    })
    .await
    .expect("actual LegacyTls first-flight deadline")
}

#[tokio::test]
async fn tls_seam_actual_unsigned_legacy_tunnel_offers_http11() {
    let record = legacy_flight().await.expect("actual LegacyTls flight");
    let hello = aegis_quic_boring::fingerprint::clienthello::parse(&record[5..]).unwrap();
    assert_eq!(hello.alpn, vec![b"http/1.1".to_vec()]);
    assert!(!hello.has_extension(0xca34));
}
