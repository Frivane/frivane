//! Live held-client data plane and authorization lifetime, on owned loopback sockets.
use super::*;

#[tokio::test]
async fn held_udp_datagrams_echo_and_drop_with_their_driver() {
    for backend in [
        aegis_core::RelayTlsBackend::Rustls,
        aegis_core::RelayTlsBackend::ChromeLikeExperimental,
    ] {
        held_udp_case(backend).await;
    }
}

async fn held_udp_case(backend: aegis_core::RelayTlsBackend) {
    tokio::time::timeout(Duration::from_secs(12), async {
        let lab = Lab::new().await;
        let credentials = lab.settings.inner_tls.as_ref().unwrap();
        let prepared =
            aegis_client::prepared_enrolled_quic::PreparedQuicClient::from_held_for_backend(
                &std::fs::read(&lab._identity.outer_ca).unwrap(),
                &std::fs::read(&credentials.cert).unwrap(),
                &std::fs::read(&credentials.key).unwrap(),
                backend,
            )
            .unwrap();
        println!(
            "held UDP backend={backend:?} chrome_built={}",
            cfg!(feature = "chrome-like-quic")
        );
        let held = prepared
            .connect(
                lab.quic,
                "site.test",
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                Duration::from_secs(5),
                Arc::new(()),
            )
            .await
            .unwrap();
        let binding = held.datagrams().expect("held H3 must negotiate DATAGRAM");
        let (outer, driver) = held.into_parts();
        let driver = Driver(tokio::spawn(async move {
            let _ = driver.await;
        }));
        let identity = secure_channel::Client::load(credentials).unwrap();
        let mut inner = identity.connect(outer).await.unwrap();
        assert_eq!(
            inner.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "DATAGRAM keys must come from a hybrid inner TLS handshake, even with a classical outer carrier"
        );
        let mut material = zeroize::Zeroizing::new([0; 64]);
        inner
            .get_ref()
            .1
            .export_keying_material(
                &mut *material,
                secure_channel::quic_datagram::EXPORTER,
                None,
            )
            .unwrap();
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
        assert_eq!(inner.read_u8().await.unwrap(), 0);
        let keys = secure_channel::quic_datagram::Keys::new(material, true);
        let (mut data, pump) = secure_channel::quic_datagram::channel(binding, keys, inner);
        let pump = Driver(tokio::spawn(async move {
            let _ = pump.await;
        }));
        for size in [160, 1400, 8192, 160] {
            let payload = vec![0x6a; size];
            secure_channel::datagram::write(&mut data, &payload)
                .await
                .unwrap();
            assert_eq!(
                secure_channel::datagram::read(&mut data)
                    .await
                    .unwrap()
                    .unwrap(),
                payload
            );
        }
        drop(driver);
        let closed = tokio::time::timeout(
            Duration::from_secs(3),
            secure_channel::datagram::read(&mut data),
        )
        .await
        .unwrap();
        assert!(
            !matches!(closed, Ok(Some(_))),
            "held owner drop must terminate the data plane"
        );
        drop((data, pump));
        lab.finish().await;
    })
    .await
    .expect("held DATAGRAM lifecycle is bounded");
}

#[tokio::test]
async fn enrolled_udp_datagram_revocation_ends_the_live_data_plane() {
    use secure_channel::registry::{publish_snapshot, DeviceRegistry};
    let lab = Lab::with_registry(true).await;
    let (mut data, driver) = open_with_endpoint(
        &lab.settings,
        lab.target.ip().to_string(),
        lab.target.port(),
        secure_channel::Transport::Udp,
        None,
        Some(CarrierChannel::MasqueQuic),
    )
    .await
    .unwrap();
    secure_channel::datagram::write(&mut data, b"before-revocation")
        .await
        .unwrap();
    assert_eq!(
        secure_channel::datagram::read(&mut data)
            .await
            .unwrap()
            .unwrap(),
        b"before-revocation"
    );
    let path = lab._identity.directory.path().join("devices.json");
    let mut registry = DeviceRegistry::load(&path).unwrap();
    registry.generation += 1;
    registry.devices[0].revoked = true;
    publish_snapshot(&path, &registry).unwrap();
    let closed = tokio::time::timeout(
        Duration::from_secs(4),
        secure_channel::datagram::read(&mut data),
    )
    .await
    .expect("registry watcher must terminate active DATAGRAM");
    assert!(
        !matches!(closed, Ok(Some(_))),
        "revoked authorization retained a data plane"
    );
    drop((data, driver));
    lab.finish().await;
}

#[tokio::test]
async fn held_silent_udp_is_classified_before_the_carrier_deadline() {
    let lab = Lab::new().await;
    let credentials = lab.settings.inner_tls.as_ref().unwrap();
    let prepared = aegis_client::prepared_enrolled_quic::PreparedQuicClient::from_held(
        &std::fs::read(&lab._identity.outer_ca).unwrap(),
        &std::fs::read(&credentials.cert).unwrap(),
        &std::fs::read(&credentials.key).unwrap(),
    )
    .unwrap();
    let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let error = match prepared
        .connect(
            blocked.local_addr().unwrap(),
            "site.test",
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            Duration::from_millis(500),
            Arc::new(()),
        )
        .await
    {
        Ok(_) => panic!("a blackholed UDP pin connected"),
        Err(error) => error,
    };
    assert_eq!(
        aegis_client::prepared_enrolled_quic::pre_auth_transport_failure(&error),
        Some(true),
        "{error:#}"
    );
    drop(blocked);
    lab.finish().await;
}
