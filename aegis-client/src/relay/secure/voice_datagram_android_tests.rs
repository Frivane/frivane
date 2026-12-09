//! Android's shared relay entrypoints, using disposable loopback targets.
use super::*;

#[tokio::test]
async fn android_udp_h2_fallback_has_a_pool_separate_from_tcp() {
    reuse_outer_scope(async {
        let mut lab = Lab::new().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        lab.tasks.0.spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let (mut read, mut write) = socket.split();
            tokio::io::copy(&mut read, &mut write).await?;
            Ok(())
        });
        lab.settings.server = lab.tcp.to_string();
        let (mut tcp, tcp_owner) = open_with_endpoint(
            &lab.settings,
            target.ip().to_string(),
            target.port(),
            secure_channel::Transport::Tcp,
            None,
            Some(CarrierChannel::DirectH2),
        )
        .await
        .unwrap();
        let (mut udp, udp_owner) = open_with_endpoint(
            &lab.settings,
            lab.target.ip().to_string(),
            lab.target.port(),
            secure_channel::Transport::Udp,
            None,
            Some(CarrierChannel::DirectH2),
        )
        .await
        .unwrap();
        let (other, other_owner) = open_with_endpoint(
            &lab.settings,
            lab.target.ip().to_string(),
            lab.target.port(),
            secure_channel::Transport::Udp,
            None,
            Some(CarrierChannel::DirectH2),
        )
        .await
        .unwrap();
        assert!(!Arc::ptr_eq(
            tcp_owner.kept.as_ref().unwrap(),
            udp_owner.kept.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            udp_owner.kept.as_ref().unwrap(),
            other_owner.kept.as_ref().unwrap()
        ));
        secure_channel::datagram::write(&mut udp, b"voice-fallback")
            .await
            .unwrap();
        assert_eq!(
            secure_channel::datagram::read(&mut udp)
                .await
                .unwrap()
                .unwrap(),
            b"voice-fallback"
        );
        drop((udp, udp_owner, other, other_owner));
        tcp.write_all(b"alive").await.unwrap();
        tcp.flush().await.unwrap();
        let mut reply = [0; 5];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"alive");
        drop((tcp, tcp_owner));
        retire_fixture_pools(&lab.settings).await;
        lab.finish().await;
    })
    .await;
}

async fn retire_fixture_pools(settings: &RelaySettings) {
    let tcp = outer_pool_key(settings);
    let udp = pool_partition::for_transport(secure_channel::Transport::Udp, async {
        outer_pool_key(settings)
    })
    .await;
    let retired = {
        let mut pool = outer_pool().lock().await;
        (pool.remove(&tcp), pool.remove(&udp))
    };
    drop(retired);
}

#[tokio::test]
async fn android_udp_datagram_owners_are_isolated_for_the_same_target() {
    let lab = Lab::new().await;
    let open = || {
        open_with_endpoint(
            &lab.settings,
            lab.target.ip().to_string(),
            lab.target.port(),
            secure_channel::Transport::Udp,
            None,
            Some(CarrierChannel::MasqueQuic),
        )
    };
    let (a, b) = tokio::join!(open(), open());
    let (mut first, first_owner) = a.unwrap();
    let (mut second, second_owner) = b.unwrap();
    assert_ne!(
        first_owner.quic.as_ref().unwrap().stable_id(),
        second_owner.quic.as_ref().unwrap().stable_id()
    );
    secure_channel::datagram::write(&mut first, b"source-a")
        .await
        .unwrap();
    secure_channel::datagram::write(&mut second, b"source-b")
        .await
        .unwrap();
    assert_eq!(
        secure_channel::datagram::read(&mut first)
            .await
            .unwrap()
            .unwrap(),
        b"source-a"
    );
    assert_eq!(
        secure_channel::datagram::read(&mut second)
            .await
            .unwrap()
            .unwrap(),
        b"source-b"
    );
    drop((first, first_owner));
    secure_channel::datagram::write(&mut second, b"still-b")
        .await
        .unwrap();
    assert_eq!(
        secure_channel::datagram::read(&mut second)
            .await
            .unwrap()
            .unwrap(),
        b"still-b"
    );
    assert!(
        second_owner
            .quic
            .as_ref()
            .unwrap()
            .stats()
            .frame_tx
            .datagram
            >= 2
    );
    drop((second, second_owner));
    lab.finish().await;
}

#[tokio::test]
async fn android_dns_entrypoint_uses_the_admitted_datagram_route() {
    use aegis_core::{
        carrier_program::{CarrierProgramSettings, CarrierRoute},
        RelayEndpointSettings,
    };
    let mut lab = Lab::new().await;
    let unavailable_h2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2 = unavailable_h2.local_addr().unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = dns.local_addr().unwrap();
    let query =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04echo\x04test\x00\x00\x01\x00\x01";
    let question = query.to_vec();
    let server = tokio::spawn(async move {
        let mut bytes = [0; 512];
        let (n, peer) = dns.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], question);
        let mut response = question;
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        response
            .extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\xc0\x00\x02\x01");
        dns.send_to(&response, peer).await.unwrap();
        response
    });
    lab.settings.endpoints = [lab.quic, h2]
        .into_iter()
        .map(|peer| RelayEndpointSettings {
            server: peer.to_string(),
            server_name: "site.test".into(),
            masque_server: None,
            masque_server_name: None,
        })
        .collect();
    lab.settings.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    let reply = super::super::super::run_relay_udp_datagram_once(
        &lab.settings,
        crate::socks5::ConnectTarget {
            host: target.ip().to_string(),
            port: target.port(),
        },
        query,
    )
    .await
    .unwrap();
    assert_eq!(reply, server.await.unwrap());
    lab.finish().await;
}
