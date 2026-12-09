//! Complete native QUIC handshake and stream exchange with an owned local peer.
//! This checks the bridge, not an HTTP/3/Safari application fingerprint.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn server(cert: rcgen::CertifiedKey) -> quinn::Endpoint {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn quic_uses_explicit_roots_and_transports_plaintext() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let connector = NativeConnector::loopback(roots).unwrap();
        let endpoint = server(cert);
        let accepting = endpoint.clone();
        let peer = tokio::spawn(async move {
            let connection = accepting.accept().await.unwrap().await.unwrap();
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            let mut ping = [0; 4];
            receive.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            send.write_all(b"pong").await.unwrap();
            send.finish().unwrap();
            assert!(receive.read_to_end(16).await.unwrap().is_empty());
            connection
        });
        let mut stream = connector
            .open(
                endpoint.local_addr().unwrap(),
                "localhost".try_into().unwrap(),
                Protocol::Quic,
            )
            .await
            .unwrap();
        assert_eq!(stream.alpn_protocol(), b"h3");
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut pong = [0; 4];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        stream.shutdown().await.unwrap();
        let connection = peer.await.unwrap();
        drop(stream);
        connection.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
    })
    .await
    .unwrap();
}
