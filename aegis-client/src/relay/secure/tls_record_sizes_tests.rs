//! Actual encrypted writes on the production enrolled H2 bootstrap, loopback.
use super::{scope, Trace};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn server_config(cert: &rcgen::CertifiedKey) -> rustls::ServerConfig {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        )),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.send_tls13_tickets = 0;
    config
}

async fn measure() -> Vec<usize> {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, cert.cert.pem()).unwrap();
    let config = server_config(&cert);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut peer = super::super::Driver(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(tcp)
            .await
            .unwrap();
        let mut h2 = h2::server::handshake(tls).await.unwrap();
        let (mut request, mut response) = h2.accept().await.unwrap().unwrap();
        let mut send = response
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let mut body = Vec::new();
        while body.len() < 10 {
            let chunk = std::future::poll_fn(|cx| {
                let _ = h2.poll_closed(cx);
                request.body_mut().poll_data(cx)
            })
            .await
            .unwrap()
            .unwrap();
            body.extend_from_slice(&chunk);
        }
        assert_eq!(&body, b"\0\0\0\0\x05hello");
        send.send_data(bytes::Bytes::from(body), true).unwrap();
        while let Some(Ok(_)) = h2.accept().await {}
    }));
    let settings = aegis_core::RelaySettings {
        server: addr.to_string(),
        server_name: "127.0.0.1".into(),
        tls_backend: aegis_core::RelayTlsBackend::ChromeLikeExperimental,
        ca_cert: Some(ca),
        ..Default::default()
    };
    let trace = Arc::new(Mutex::new(Trace::default()));
    let observed = scope(trace.clone(), async {
        let connector = super::super::explicit_outer_tls(&settings).unwrap();
        let (mut stream, _driver) = super::super::outer_grpc(
            &settings,
            connector,
            &std::sync::atomic::AtomicBool::new(false),
            aegis_core::https_bridge::Purpose::Enrollment,
            crate::relay::secure::optimistic::Post::Wait,
        )
        .await
        .unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut echo = [0; 5];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");
        trace.lock().unwrap().sizes().unwrap()
    })
    .await;
    (&mut peer.0).await.unwrap();
    observed
}

fn report(observed: &[usize]) -> serde_json::Value {
    let reference = [92, 31, 359, 36];
    serde_json::json!({"schema":"aegis_h2_tls_record_sizes_v1","observed_wire_lengths":observed,
        "chrome15778_reference_wire_lengths":reference,"same_lengths":observed==reference,
        "includes_tls_header":true,"after_client_handshake_flush":true,"qualified":false,
        "source_commit_hint":option_env!("AEGIS_BUILD_GIT_SHA"),"artifact_provenance_required":true,
        "context":"production enrolled gRPC bootstrap; TLS1.3 h2 loopback echo; 5-byte app payload",
        "same_http_request_as_browser_fetch":false,"reference_source":"report section5.4 NetLog, not independent pcap"})
}

#[tokio::test]
async fn tls_record_observed_h2_start_is_compared_without_shaping() {
    let observed = tokio::time::timeout(Duration::from_secs(10), measure())
        .await
        .expect("H2 record observation deadline");
    assert!(!observed.is_empty());
    assert!(observed.iter().all(|n| (6..=18437).contains(n)));
    eprintln!("{}", report(&observed)); // lengths/context only, never any traffic/key bytes
}

#[tokio::test]
#[ignore = "explicit fresh private report path required; loopback QA only"]
async fn capture_tls_h2_record_sizes() {
    let path = std::path::PathBuf::from(
        std::env::var("AEGIS_TLS_RECORD_REPORT").expect("fresh private report path"),
    );
    assert!(
        path.is_absolute()
            && path.parent().unwrap().canonicalize().unwrap() == path.parent().unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let parent = path.parent().unwrap().metadata().unwrap();
        assert_eq!(parent.mode() & 0o777, 0o700);
        // SAFETY: getuid has no pointer arguments or side effects.
        assert_eq!(parent.uid(), unsafe { libc::getuid() });
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .unwrap();
        let observed = tokio::time::timeout(Duration::from_secs(10), measure())
            .await
            .expect("H2 record deadline");
        use std::io::Write;
        file.write_all(&serde_json::to_vec(&report(&observed)).unwrap())
            .unwrap();
        file.sync_all().unwrap();
    }
    #[cfg(not(unix))]
    panic!("private report writer not admitted on this platform");
}
