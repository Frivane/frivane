use std::sync::Arc;

async fn version_negotiation(mut config: quinn::EndpointConfig) -> Vec<u8> {
    // Одинаковый seed фиксирует случайный байт VN для полного сравнения ответа.
    config.rng_seed(Some([0x42; 32]));
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let tls =
        quinn::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let server =
        quinn::Endpoint::new(config, Some(tls), socket, Arc::new(quinn::TokioRuntime)).unwrap();
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut initial = vec![0xc0, 0x11, 0x22, 0x33, 0x44, 8];
    initial.extend_from_slice(&[0x01; 8]);
    initial.push(8);
    initial.extend_from_slice(&[0x02; 8]);
    initial.resize(1200, 0);
    client
        .send_to(&initial, server.local_addr().unwrap())
        .await
        .unwrap();
    let mut reply = [0; 1500];
    let (length, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.recv_from(&mut reply),
    )
    .await
    .unwrap()
    .unwrap();
    server.close(0u32.into(), b"done");
    reply[..length].to_vec()
}

#[tokio::test]
async fn quic_v2_base_default_version_negotiation_wire() {
    let reply = version_negotiation(quinn::EndpointConfig::default()).await;
    // Полный эталон cdb696836 при фиксированном seed, включая случайный байт.
    assert_eq!(reply.len(), 55);
    assert_eq!(&reply[..5], &[0xf2, 0, 0, 0, 0]);
    assert_eq!(
        &reply[5..23],
        &[&[8][..], &[0x02; 8], &[8], &[0x01; 8]].concat()
    );
    // Порядок версий на cdb696836: GREASE, v1, затем шесть draft-версий.
    let versions: Vec<_> = reply[23..]
        .chunks_exact(4)
        .map(|v| u32::from_be_bytes(v.try_into().unwrap()))
        .collect();
    assert_eq!(
        versions,
        [
            0x0a1a_2a3a,
            1,
            0xff00_001d,
            0xff00_001e,
            0xff00_001f,
            0xff00_0020,
            0xff00_0021,
            0xff00_0022
        ]
    );
    println!("VN cdb696836 EndpointConfig::default(): {reply:02x?}");
}

#[tokio::test]
async fn quic_v2_disabled_version_negotiation_matches_base_wire() {
    // На cdb696836 сервер использовал EndpointConfig::default(). Сравниваем
    // весь UDP-ответ, включая CID, порядок версий и случайный байт заголовка.
    let base = version_negotiation(quinn::EndpointConfig::default()).await;
    let disabled = version_negotiation(super::endpoint_config(false)).await;
    assert_eq!(disabled, base);
    let enabled = version_negotiation(super::endpoint_config(true)).await;
    let mut expected = base;
    expected.extend_from_slice(&0x6b33_43cf_u32.to_be_bytes());
    assert_eq!(enabled, expected);
}
