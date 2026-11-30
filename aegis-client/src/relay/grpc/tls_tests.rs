use super::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn tls_seam_grpc_http11_selection_sends_no_h2_or_credentials() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, cert.cert.pem()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
    )
    .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    server.send_tls13_tickets = 0;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let settings = RelaySettings {
        server: address.to_string(),
        server_name: "127.0.0.1".into(),
        ca_cert: Some(ca),
        tls_backend: aegis_core::RelayTlsBackend::ChromeLikeExperimental,
        ..Default::default()
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        let peer = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(tcp)
                .await
                .unwrap();
            let mut buf = [0; 24];
            match tls.read(&mut buf).await {
                Ok(n) => assert_eq!(n, 0, "no H2 preface/device bytes after http/1.1 selection"),
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
            }
        };
        let client = async {
            let authority =
                aegis_client::relay_endpoint_policy::relay_transport_authority(&settings).unwrap();
            let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let error = connect(&settings, tcp, &authority, b"h2", None)
                .await
                .err()
                .expect("http/1.1 refused");
            assert!(error.to_string().contains("requires negotiated h2"));
        };
        tokio::join!(peer, client);
    })
    .await
    .expect("negotiated-protocol refusal deadline");
}
