//! A real QUIC handshake crosses the tunnel with an application MTU of 1350.
use super::*;

fn application_endpoints() -> (quinn::Endpoint, quinn::Endpoint) {
    let certified = rcgen::generate_simple_self_signed(vec!["application.test".into()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"udp-fixture".to_vec()];
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1350);
    let transport = Arc::new(transport);
    server.transport_config(transport.clone());
    let server = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"udp-fixture".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    config.transport_config(transport);
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(config);
    (server, client)
}

async fn relay_proxy(
    proxy: Arc<UdpSocket>,
    data: aegis_core::carrier_runtime::OwnedCarrier,
    owner: CarrierDriver,
    observed: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let _owner = owner;
    let (mut reader, mut writer) = tokio::io::split(data);
    let (peer, known_peer) = oneshot::channel();
    let up = async {
        let mut peer = Some(peer);
        let mut bytes = vec![0; 65535];
        loop {
            let (n, from) = proxy.recv_from(&mut bytes).await?;
            if let Some(peer) = peer.take() {
                let _ = peer.send(from);
            }
            if n > 1200 {
                observed.store(true, Ordering::Relaxed);
            }
            secure_channel::datagram::write(&mut writer, &bytes[..n]).await?;
        }
        #[allow(unreachable_code)]
        io::Result::Ok(())
    };
    let down = async {
        let peer = known_peer.await.map_err(io::Error::other)?;
        while let Some(bytes) = secure_channel::datagram::read(&mut reader).await? {
            proxy.send_to(&bytes, peer).await?;
        }
        io::Result::Ok(())
    };
    tokio::try_join!(up, down)?;
    Ok(())
}

#[tokio::test]
async fn application_quic_initial_and_response_survive_large_udp_packets() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut lab = Lab::new().await;
        let (server, client) = application_endpoints();
        let target = server.local_addr().unwrap();
        let (data, owner) = open_with_endpoint(
            &lab.settings,
            target.ip().to_string(),
            target.port(),
            secure_channel::Transport::Udp,
            None,
            Some(CarrierChannel::MasqueQuic),
        )
        .await
        .unwrap();
        let proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_peer = proxy.local_addr().unwrap();
        let large = Arc::new(AtomicBool::new(false));
        let observed = large.clone();
        lab.tasks.0.spawn(relay_proxy(proxy, data, owner, observed));
        lab.tasks.0.spawn(async move {
            let connection = server.accept().await.unwrap().await?;
            let (mut send, mut receive) = connection.accept_bi().await?;
            let bytes = receive.read_to_end(4096).await?;
            send.write_all(&bytes).await?;
            send.finish()?;
            connection.closed().await;
            Ok(())
        });
        let connection = client
            .connect(proxy_peer, "application.test")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        send.write_all(b"QUIC application through enrolled UDP")
            .await
            .unwrap();
        send.finish().unwrap();
        assert_eq!(
            receive.read_to_end(4096).await.unwrap(),
            b"QUIC application through enrolled UDP"
        );
        assert!(
            large.load(Ordering::Relaxed),
            "the application Initial never exceeded the DATAGRAM limit"
        );
        println!("application QUIC handshake and echo succeeded with MTU 1350");
        client.close(0u32.into(), b"fixture done");
        // The proxy owns the enrolled driver. Release it before asking the
        // relay listener to stop, just as a real application flow would end.
        lab.tasks.0.abort_all();
        while lab.tasks.0.join_next().await.is_some() {}
        lab.finish().await;
    })
    .await
    .expect("application QUIC exchange deadline");
}
