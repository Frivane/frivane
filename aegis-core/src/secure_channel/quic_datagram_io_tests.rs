//! Framing and reliable overflow at the maximum UDP size, without OS UDP caps.
use super::*;

async fn pair() -> (
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let config =
        quinn::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap();
    let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    let opening = client
        .connect(server.local_addr().unwrap(), "relay.test")
        .unwrap();
    let accepting = async { server.accept().await.unwrap().await.unwrap() };
    let (a, b) = tokio::join!(opening, accepting);
    (client, server, a.unwrap(), b)
}

#[tokio::test]
async fn reliable_overflow_preserves_maximum_frames_and_returns_to_datagrams() {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let (client, server, a, b) = pair().await;
        let (control_a, control_b) = tokio::io::duplex(127);
        let (mut left, pump_a) = channel(
            Binding::new(a.clone(), 0).unwrap(),
            Keys::new(Zeroizing::new([9; 64]), true),
            control_a,
        );
        let (mut right, pump_b) = channel(
            Binding::new(b.clone(), 0).unwrap(),
            Keys::new(Zeroizing::new([9; 64]), false),
            control_b,
        );
        let exchange = async {
            for size in [0, 160, 1232, datagram::MAX_PAYLOAD, 160] {
                let payload = vec![0x71; size];
                // Split even the local length prefix across independent writes.
                let prefix = (size as u16).to_be_bytes();
                left.write_all(&prefix[..1]).await.unwrap();
                left.write_all(&prefix[1..]).await.unwrap();
                left.write_all(&payload).await.unwrap();
                left.flush().await.unwrap();
                assert_eq!(datagram::read(&mut right).await.unwrap().unwrap(), payload);
                datagram::write(&mut right, &payload).await.unwrap();
                assert_eq!(datagram::read(&mut left).await.unwrap().unwrap(), payload);
            }
            // Exactly the empty packet and two voice packets used DATAGRAM.
            assert_eq!(a.stats().frame_tx.datagram, 3);
            assert_eq!(b.stats().frame_tx.datagram, 3);
            left.write_all(&[0]).await.unwrap();
            assert_eq!(
                left.shutdown().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            right.write_all(&65508u16.to_be_bytes()).await.unwrap_err();
        };
        tokio::select! {
            _ = exchange => {},
            result = pump_a => panic!("left pump ended early: {result:?}"),
            result = pump_b => panic!("right pump ended early: {result:?}"),
        }
        client.close(0u32.into(), b"fixture done");
        server.close(0u32.into(), b"fixture done");
    })
    .await
    .expect("maximum UDP framing deadline");
}
