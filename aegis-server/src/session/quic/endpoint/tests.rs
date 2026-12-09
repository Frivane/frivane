use super::*;

#[tokio::test]
async fn quic_v2_flag_controls_server_handshake() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    for enabled in [false, true] {
        let server_config =
            quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key.clone_key().into())
                .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = quinn::Endpoint::new(
            endpoint_config(enabled),
            Some(server_config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        for version in [1, 0x6b33_43cf] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut client = quinn::Endpoint::new(
                endpoint_config(true),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap();
            let mut config =
                quinn::ClientConfig::with_root_certificates(Arc::new(roots.clone())).unwrap();
            config.version(version);
            client.set_default_client_config(config);
            let attempt = client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap();
            if version == 0x6b33_43cf && !enabled {
                let error = tokio::time::timeout(std::time::Duration::from_secs(2), attempt)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert!(matches!(error, quinn::ConnectionError::VersionMismatch));
                continue;
            }
            let accepted = async { server.accept().await.unwrap().await.unwrap() };
            let (client_conn, server_conn) =
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    tokio::join!(attempt, accepted)
                })
                .await
                .unwrap();
            let client_conn = client_conn.unwrap();
            let send = async {
                let (mut send, mut receive) = client_conn.open_bi().await.unwrap();
                send.write_all(b"v2 application echo").await.unwrap();
                send.finish().unwrap();
                assert_eq!(
                    receive.read_to_end(100).await.unwrap(),
                    b"v2 application echo"
                );
            };
            let echo = async {
                let (mut send, mut receive) = server_conn.accept_bi().await.unwrap();
                let bytes = receive.read_to_end(100).await.unwrap();
                send.write_all(&bytes).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(send, echo);
            })
            .await
            .unwrap();
            client.close(0u32.into(), b"done");
        }
        server.close(0u32.into(), b"done");
    }
}

#[test]
fn quic_v2_config_defaults_to_previous_versions() {
    assert!(!crate::config::TransportConfig::default().quic_v2_fallback);
    let defaults = format!("{:?}", endpoint_config(false));
    assert_eq!(defaults, format!("{:?}", quinn::EndpointConfig::default()));
    assert!(format!("{:?}", endpoint_config(true)).contains("1798521807"));
}
