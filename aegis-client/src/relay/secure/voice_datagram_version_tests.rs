//! A live version-1 H3 peer must receive no inner bytes before H2 fallback.
use super::*;
use aegis_core::{
    carrier_program::{CarrierProgramSettings, CarrierRoute},
    RelayEndpointSettings,
};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

fn old_peer(lab: &Lab) -> quinn::Endpoint {
    let identity = &lab._identity;
    let cert = CertificateDer::pem_file_iter(&identity.outer_ca)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(&identity.outer_key).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(cert, key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap()
}

async fn serve_old_peer(endpoint: quinn::Endpoint) -> usize {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    let mut builder = h3::server::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let mut h3 = builder
        .build::<_, bytes::Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    let resolver = h3.accept().await.unwrap().unwrap();
    let (request, mut stream) = resolver.resolve_request().await.unwrap();
    let header = secure_channel::quic_datagram::HEADER;
    assert_eq!(request.headers()[header], "2");
    stream
        .send_response(
            http::Response::builder()
                .status(200)
                .header(header, "1")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut received = 0;
    loop {
        tokio::select! {
            data = stream.recv_data() => match data {
                Ok(Some(data)) => received += bytes::Buf::remaining(&data),
                _ => break,
            },
            _ = connection.closed() => break,
            _ = h3.accept() => break,
        }
    }
    received
}

#[tokio::test]
async fn version_one_peer_falls_back_to_h2_before_inner_tls_and_open() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let lab = Lab::new().await;
        let endpoint = old_peer(&lab);
        let peer = endpoint.local_addr().unwrap();
        let server = tokio::spawn(serve_old_peer(endpoint));
        let mut routed = lab.settings.clone();
        routed.server = lab.tcp.to_string();
        routed.endpoints = [lab.tcp, peer]
            .into_iter()
            .map(|peer| RelayEndpointSettings {
                server: peer.to_string(),
                server_name: "site.test".into(),
                masque_server: None,
                masque_server_name: None,
            })
            .collect();
        routed.carrier_program = Some(CarrierProgramSettings {
            routes: vec![
                CarrierRoute {
                    channel: CarrierChannel::MasqueQuic,
                    endpoint_index: 1,
                },
                CarrierRoute {
                    channel: CarrierChannel::DirectH2,
                    endpoint_index: 0,
                },
            ],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        let payload = vec![0x71; 1300];
        let reply = super::super::super::run_relay_udp_datagram_once(
            &routed,
            crate::socks5::ConnectTarget {
                host: lab.target.ip().to_string(),
                port: lab.target.port(),
            },
            &payload,
        )
        .await
        .unwrap();
        assert_eq!(reply, payload);
        assert_eq!(server.await.unwrap(), 0, "old peer received inner TLS/Open");
        lab.finish().await;
    })
    .await
    .expect("version fallback deadline");
}
