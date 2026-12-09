//! Carrier refusal is terminal after authentication; recovery keeps TCP alive.
use super::*;

#[tokio::test]
async fn quic_udp_certificate_and_target_refusals_do_not_become_carrier_outages() {
    let lab = Lab::configured(false, |cfg| cfg.target_policy.allowed_ports = vec![53]).await;
    let mut wrong_name = lab.settings.clone();
    wrong_name.server_name = "wrong.test".into();
    let error = match open_with_endpoint(
        &wrong_name,
        lab.target.ip().to_string(),
        lab.target.port(),
        secure_channel::Transport::Udp,
        None,
        Some(CarrierChannel::MasqueQuic),
    )
    .await
    {
        Ok(_) => panic!("wrong QUIC certificate name was accepted"),
        Err(error) => error,
    };
    assert!(
        !retryable_pre_auth_failure(&error),
        "certificate refusal allowed fallback: {error:#}"
    );
    let error = match open_with_endpoint(
        &lab.settings,
        lab.target.ip().to_string(),
        7,
        secure_channel::Transport::Udp,
        None,
        Some(CarrierChannel::MasqueQuic),
    )
    .await
    {
        Ok(_) => panic!("forbidden UDP target was accepted"),
        Err(error) => error,
    };
    assert!(
        !retryable_pre_auth_failure(&error),
        "target refusal allowed fallback: {error:#}"
    );
    lab.finish().await;
}

#[tokio::test]
async fn preferred_quic_udp_recovers_while_the_original_tcp_remains_open() {
    let mut lab = Lab::new().await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    lab.tasks.0.spawn(async move {
        let (mut socket, _) = target.accept().await?;
        let (mut reader, mut writer) = socket.split();
        tokio::io::copy(&mut reader, &mut writer).await?;
        Ok(())
    });
    let mut h2 = lab.settings.clone();
    h2.server = lab.tcp.to_string();
    let (mut tcp, tcp_owner) = open_with_endpoint(
        &h2,
        target_addr.ip().to_string(),
        target_addr.port(),
        secure_channel::Transport::Tcp,
        None,
        Some(CarrierChannel::DirectH2),
    )
    .await
    .unwrap();
    tcp.write_all(b"before").await.unwrap();
    tcp.flush().await.unwrap();
    let mut reply = [0; 6];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"before");
    // The same preferred UDP pin starts blackholed, then recovers.
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_peer = proxy.local_addr().unwrap();
    let available = Arc::new(AtomicBool::new(false));
    let forwarding = available.clone();
    let upstream = lab.quic;
    lab.tasks.0.spawn(async move {
        let mut client = None;
        let mut buffer = [0; 65535];
        loop {
            let (n, from) = proxy.recv_from(&mut buffer).await?;
            if !forwarding.load(Ordering::Acquire) {
                continue;
            }
            if from == upstream {
                if let Some(client) = client {
                    proxy.send_to(&buffer[..n], client).await?;
                }
            } else {
                client = Some(from);
                proxy.send_to(&buffer[..n], upstream).await?;
            }
        }
    });
    use aegis_core::{
        carrier_program::{CarrierProgramSettings, CarrierRoute},
        RelayEndpointSettings,
    };
    let mut routed = lab.settings.clone();
    routed.server = lab.tcp.to_string();
    routed.connect_timeout_ms = 500;
    routed.endpoints = [lab.tcp, proxy_peer]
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
    let response = super::super::super::run_relay_udp_datagram_once(
        &routed,
        crate::socks5::ConnectTarget {
            host: lab.target.ip().to_string(),
            port: lab.target.port(),
        },
        b"h2-fallback",
    )
    .await
    .unwrap();
    assert_eq!(response, b"h2-fallback");
    available.store(true, Ordering::Release);
    // New associations can use the recovered preferred pin. The TCP owner is unchanged.
    lab.settings.server = proxy_peer.to_string();
    let (mut udp, udp_owner) = open_with_endpoint(
        &lab.settings,
        lab.target.ip().to_string(),
        lab.target.port(),
        secure_channel::Transport::Udp,
        None,
        Some(CarrierChannel::MasqueQuic),
    )
    .await
    .unwrap();
    secure_channel::datagram::write(&mut udp, b"restored-voice")
        .await
        .unwrap();
    assert_eq!(
        secure_channel::datagram::read(&mut udp)
            .await
            .unwrap()
            .unwrap(),
        b"restored-voice"
    );
    assert!(udp_owner.quic.as_ref().unwrap().stats().frame_tx.datagram >= 1);
    tcp.write_all(b"after!").await.unwrap();
    tcp.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"after!");
    drop((udp, udp_owner, tcp, tcp_owner));
    lab.finish().await;
}
