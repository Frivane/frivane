//! A malformed HTTP Datagram is a causal oracle for starting the receive pump.
//! It must remain queued through outer auth, promote and target policy.
use super::*;

#[tokio::test]
async fn datagram_reader_waits_for_inner_auth_promote_and_allowed_target() {
    for allowed in [false, true] {
        tokio::time::timeout(Duration::from_secs(8), async {
            let lab = Lab::configured(false, |cfg| {
                if !allowed {
                    cfg.target_policy.allowed_ports = vec![53];
                }
            })
            .await;
            let credentials = lab.settings.inner_tls.as_ref().unwrap();
            let established = AtomicBool::new(false);
            let watch = Arc::new(QuicWatch {
                udp_rx: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                conn: std::sync::Mutex::new(None),
            });
            let (outer, driver) = enrolled::dial_enrolled_quic(&lab.settings, &established, watch)
                .await
                .unwrap();
            assert!(driver.datagrams.is_some());
            let connection = driver.quic.as_ref().unwrap().clone();
            // No inner TLS has been sent, so promote cannot have run.
            connection
                .send_datagram(bytes::Bytes::from_static(&[0xff; 96]))
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(connection.close_reason().is_none(), "read before promote");
            let identity = secure_channel::Client::load(credentials).unwrap();
            let mut inner = identity.connect(outer).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                connection.close_reason().is_none(),
                "read before Open/target policy"
            );
            secure_channel::write_open(
                &mut inner,
                &OpenRequest {
                    version: secure_channel::quic_datagram::OPEN_VERSION,
                    transport: secure_channel::Transport::Udp,
                    host: lab.target.ip().to_string(),
                    port: lab.target.port(),
                },
            )
            .await
            .unwrap();
            if !allowed {
                assert_eq!(inner.read_u8().await.unwrap(), 1);
            }
            let closed = tokio::time::timeout(Duration::from_secs(2), connection.closed()).await;
            if allowed {
                // The H3 carrier owner can replace the observed close reason
                // when its byte pump ends. The causal check is that the queued
                // malformed packet ends the connection only after allowed Open.
                let reason = closed.expect("queued datagram was not read after policy");
                println!("post-policy malformed datagram closed the carrier: {reason:?}");
            } else if let Ok(quinn::ConnectionError::ApplicationClosed(close)) = closed {
                assert_ne!(
                    close.error_code.into_inner(),
                    0x33,
                    "denied policy started the reader"
                );
            }
            assert_eq!(
                connection.stats().frame_rx.datagram,
                0,
                "unauthenticated or malformed packet got a DATAGRAM reply"
            );
            drop((inner, driver));
            lab.finish().await;
        })
        .await
        .expect("admission gate exchange deadline");
    }
}

async fn budgeted_proxy(
    lab: &mut Lab,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicU64>,
    Arc<std::sync::atomic::AtomicU64>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = socket.local_addr().unwrap();
    let upstream = lab.quic;
    let request = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let response = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (sent, received) = (request.clone(), response.clone());
    lab.tasks.0.spawn(async move {
        let mut client = None;
        let mut bytes = vec![0; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut bytes).await?;
            if from == upstream {
                received.fetch_add(n as u64, Ordering::Relaxed);
                if let Some(client) = client {
                    socket.send_to(&bytes[..n], client).await?;
                }
            } else {
                client = Some(from);
                sent.fetch_add(n as u64, Ordering::Relaxed);
                socket.send_to(&bytes[..n], upstream).await?;
            }
        }
    });
    (peer, request, response)
}

#[tokio::test]
async fn unauthenticated_datagram_gets_zero_datagram_response_bytes() {
    tokio::time::timeout(Duration::from_secs(8), async {
        use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
        let mut lab = Lab::new().await;
        let (peer, request_wire, response_wire) = budgeted_proxy(&mut lab).await;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&lab._identity.outer_ca).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        let credentials = lab.settings.inner_tls.as_ref().unwrap();
        let chain = CertificateDer::pem_file_iter(&credentials.cert)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(&credentials.key).unwrap();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        )));
        let connection = endpoint
            .connect(peer, "site.test")
            .unwrap()
            .await
            .unwrap();
        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true).enable_datagram(true);
        let (mut owner, mut sender) = builder
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .unwrap();
        let owner = Driver(tokio::spawn(async move {
            let _ = owner.wait_idle().await;
        }));
        let request = http::Request::builder()
            .method("GET")
            .uri(format!(
                "https://{}",
                aegis_core::carrier_program::SECURE_QUIC_AUTHORITY
            ))
            .header(
                secure_channel::quic_datagram::HEADER,
                secure_channel::quic_datagram::VERSION,
            )
            .body(())
            .unwrap();
        // Start after outer TLS/H3 setup, before any inner authentication.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let before_request = request_wire.load(Ordering::Relaxed);
        let before_response = response_wire.load(Ordering::Relaxed);
        connection.send_datagram(bytes::Bytes::from(vec![0xff; 1190])).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut stream = sender.send_request(request).await.unwrap();
        // A normal GET receives the decoy before any inner TLS or promote.
        // Keep its H3 owner alive through delivery so the measured window
        // includes real ACKs and decoy STREAM data, not only an abrupt close.
        let decoy = stream.recv_response().await.expect("observe the real H3 decoy");
        assert!([301, 403, 404, 410].contains(&decoy.status().as_u16()));
        while let Ok(Some(_)) = stream.recv_data().await {}
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(connection.stats().frame_tx.datagram, 1);
        assert_eq!(
            connection.stats().frame_rx.datagram,
            0,
            "zero received DATAGRAM frames means zero DATAGRAM response bytes"
        );
        let request_bytes = request_wire.load(Ordering::Relaxed) - before_request;
        let response_bytes = response_wire.load(Ordering::Relaxed) - before_response;
        assert!(request_bytes >= 1190);
        assert!(response_bytes <= request_bytes,
            "pre-inner-auth wire response {response_bytes} exceeds request {request_bytes}");
        println!("pre-inner-auth wire request={request_bytes} response={response_bytes} (ACK and decoy included)");
        endpoint.close(0u32.into(), b"fixture done");
        drop((stream, sender, owner));
        lab.finish().await;
    })
    .await
    .expect("unauthenticated DATAGRAM response budget deadline");
}
