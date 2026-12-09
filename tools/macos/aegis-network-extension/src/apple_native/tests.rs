use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn roots(cert: &rcgen::CertifiedKey) -> tokio_rustls::rustls::RootCertStore {
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    roots
}

#[tokio::test]
async fn tls_uses_explicit_roots_and_transports_plaintext() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let connector = NativeConnector::loopback(roots(&cert)).unwrap();
    let mut config = tokio_rustls::rustls::ServerConfig::builder_with_provider(
        std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())
            .into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
            .accept(tcp)
            .await
            .unwrap();
        let mut data = vec![0; 320_000];
        tls.read_exact(&mut data).await.unwrap();
        assert!(data.iter().all(|b| *b == 42));
        tls.write_all(&data).await.unwrap();
        tls.shutdown().await.unwrap();
    });
    let mut stream = connector
        .open(endpoint, name(), Protocol::Tls)
        .await
        .unwrap();
    assert_eq!(stream.alpn_protocol(), b"h2");
    stream.write_all(&vec![42; 320_000]).await.unwrap();
    stream.flush().await.unwrap();
    let mut echo = Vec::new();
    stream.read_to_end(&mut echo).await.unwrap();
    assert_eq!(echo, vec![42; 320_000]);
    stream.shutdown().await.unwrap();
    server.await.unwrap();
}

fn name() -> tokio_rustls::rustls::pki_types::ServerName<'static> {
    "localhost".try_into().unwrap()
}

#[test]
fn physical_binding_refuses_tunnel_loopback_and_missing_index() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    for (name, index) in [("utun0", 1), ("lo0", 1), ("en0", 0), ("en0", u32::MAX)] {
        assert!(NativeConnector::new(roots(&cert), name, index).is_err());
    }
}
