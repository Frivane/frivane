//! Explicit laboratory v2 selection exercises the Chrome provider against rustls.
// Keep the Linux fork anchor even when the protocol tests are disabled.
mod common;

#[cfg(feature = "chrome-like-quic")]
use aegis_quic_boring::{config::ctx::Trust, session::client_config::ChromeQuicClientConfig};
#[cfg(feature = "chrome-like-quic")]
use std::{sync::Arc, time::Duration};

#[cfg(feature = "chrome-like-quic")]
#[tokio::test]
async fn quic_v2_chrome_to_rustls_authenticated_application_echo() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let ca = directory.path().join("ca.pem");
    std::fs::write(&ca, certificate.cert.pem()).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.cert.der().clone()], key.into())
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut server_endpoint = quinn::EndpointConfig::default();
    server_endpoint.supported_versions(vec![1, 0x6b33_43cf]);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = quinn::Endpoint::new(
        server_endpoint,
        Some(quinn::ServerConfig::with_crypto(Arc::new(crypto))),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    for version in [1, 0x6b33_43cf] {
        let crypto =
            ChromeQuicClientConfig::new(vec![b"h3".to_vec()], Trust::CaFile(ca.clone())).unwrap();
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.version(version);
        let mut endpoint_config =
            aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config();
        endpoint_config.supported_versions(vec![1, 0x6b33_43cf]);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client =
            quinn::Endpoint::new(endpoint_config, None, socket, Arc::new(quinn::TokioRuntime))
                .unwrap();
        client.set_default_client_config(config);
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let accepted = async { server.accept().await.unwrap().await };
        let (connection, peer) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(connecting, accepted)
        })
        .await
        .unwrap_or_else(|error| panic!("version {version:x} handshake deadline: {error}"))
        .unwrap_or_else(|error| panic!("version {version:x} handshake failed: {error}"));
        connection.force_key_update();
        peer.force_key_update();
        let send = async {
            let (mut send, mut receive) = connection.open_bi().await.unwrap();
            send.write_all(b"authenticated version-specific traffic")
                .await
                .unwrap();
            send.finish().unwrap();
            assert_eq!(
                receive.read_to_end(100).await.unwrap(),
                b"authenticated version-specific traffic"
            );
        };
        let echo = async {
            let (mut send, mut receive) = peer.accept_bi().await.unwrap();
            let bytes = receive.read_to_end(100).await.unwrap();
            send.write_all(&bytes).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(send, echo);
        })
        .await
        .unwrap();
        client.close(0u32.into(), b"done");
    }
    server.close(0u32.into(), b"done");
}
