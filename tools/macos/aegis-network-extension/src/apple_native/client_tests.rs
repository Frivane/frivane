//! The real client's held H2 path above the injected Network.framework stream.
use super::*;
use aegis_core::{
    h2_stream::H2Stream,
    https_bridge::Purpose,
    secure_channel::{grpc_io::GrpcIo, ClientSettings},
    RelaySettings, TunnelTransportFamily,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn settings() -> RelaySettings {
    RelaySettings {
        server_name: "localhost".into(),
        ca_cert: Some("/not-opened/outer.pem".into()),
        inner_tls: Some(ClientSettings {
            server_name: "inner.test".into(),
            server_ca: "/not-opened/inner.pem".into(),
            cert: "/not-opened/device.pem".into(),
            key: "/not-opened/device.key".into(),
            kx_floor: None,
        }),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
        ..RelaySettings::default()
    }
}

fn fixture() -> (rcgen::CertifiedKey, NativeConnector) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let connector = NativeConnector::loopback(roots).unwrap();
    (cert, connector)
}

#[tokio::test]
async fn held_h2_client_uses_the_injected_native_transport() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let (cert, connector) = fixture();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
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
        config.alpn_protocols = vec![b"h2".to_vec()];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(tcp)
                .await
                .unwrap();
            let mut connection = h2::server::handshake(tls).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), http::Method::POST);
            let send = respond
                .send_response(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            let mut io = GrpcIo::new(H2Stream::new(send, request.into_body()));
            let exchange = async {
                let mut ping = [0; 4];
                io.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"ping");
                io.write_all(b"pong").await.unwrap();
                io.flush().await.unwrap();
            };
            tokio::pin!(exchange);
            tokio::select! {
                () = &mut exchange => {},
                _ = connection.accept() => panic!("H2 ended before exchange"),
            }
            // Drive the response until the client drops its held connection.
            let _ = connection.accept().await;
        });
        let mut relay = settings();
        relay.server = endpoint.to_string();
        let held = aegis_client::native_outer_tls::connect_h2_from_held(
            &relay,
            None,
            Purpose::Traffic,
            endpoint,
            &connector,
        )
        .await
        .unwrap();
        let (mut stream, mut driver) = held.into_parts();
        let mut exchange = Box::pin(async {
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut pong = [0; 4];
            stream.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"pong");
        });
        tokio::select! {
            () = &mut exchange => {},
            _ = &mut driver => panic!("client driver ended before exchange"),
        }
        drop(exchange);
        drop(stream);
        drop(driver);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn required_ech_and_browser_identity_refuse_before_native_dial() {
    let (_, connector) = fixture();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut relay = settings();
    relay.ech_config_list_base64 = Some("not-read".into());
    let error = aegis_client::native_outer_tls::connect_h2_from_held(
        &relay,
        None,
        Purpose::Traffic,
        endpoint,
        &connector,
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("apple_native_ech_unavailable"));
    relay.ech_config_list_base64 = None;
    relay.browser_profile_id = Some("safari-unqualified".into());
    let error = aegis_client::native_outer_tls::connect_h2_from_held(
        &relay,
        None,
        Purpose::Traffic,
        endpoint,
        &connector,
    )
    .await
    .err()
    .unwrap();
    assert!(error
        .to_string()
        .contains("not a qualified browser profile"));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}
