//! A reply that reaches an application after it closed its UDP port must not
//! end the SOCKS association. Windows reports that reply as an error of the
//! next receive on the same socket; Unix stays silent.

use super::*;
use crate::socks5::{encode_udp_packet, ConnectTarget, UdpAssociateSourcePolicy};

#[tokio::test]
async fn a_late_reply_to_a_closed_application_port_keeps_the_association() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (direct, _direct) = start_server(direct_server(&fixture)).await;
    let (quic, _quic) = start_server(enrolled_quic_config(&fixture)).await;
    let mut relay = client(&fixture, Some(failover()));
    h2_then_quic(&mut relay, direct, quic);
    set_test_network(&relay, NetworkKey::UNKNOWN);

    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = ConnectTarget {
        host: "127.0.0.1".into(),
        port: target.local_addr().unwrap().port(),
    };
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let held = TcpStream::connect(control.local_addr().unwrap())
        .await
        .unwrap();
    let (control, _) = control.accept().await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let association = socket.local_addr().unwrap();
    let session = tokio::spawn(async move {
        super::super::run_relay_udp_associate(
            super::super::UdpSessionControl::SocksControl(control),
            socket,
            &relay,
            UdpAssociateSourcePolicy::control_only("127.0.0.1".parse().unwrap()),
        )
        .await
    });

    let mut buffer = [0u8; 256];
    let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let app_address = app.local_addr().unwrap();
    let first = encode_udp_packet(&destination, b"first").unwrap();
    app.send_to(&first, association).await.unwrap();
    let (length, relay_peer) =
        tokio::time::timeout(Duration::from_secs(12), target.recv_from(&mut buffer))
            .await
            .expect("the first datagram reaches the target")
            .unwrap();
    assert_eq!(&buffer[..length], b"first");

    drop(app);
    target.send_to(b"late", relay_peer).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !session.is_finished(),
        "a reply to a closed port ended the association"
    );

    let app = UdpSocket::bind(app_address).await.unwrap();
    let second = encode_udp_packet(&destination, b"second").unwrap();
    app.send_to(&second, association).await.unwrap();
    let (length, _) = tokio::time::timeout(Duration::from_secs(12), target.recv_from(&mut buffer))
        .await
        .expect("the association still forwards")
        .unwrap();
    assert_eq!(&buffer[..length], b"second");

    drop(held);
    tokio::time::timeout(Duration::from_secs(12), session)
        .await
        .expect("closing the control connection ends the association")
        .unwrap()
        .unwrap();
}
