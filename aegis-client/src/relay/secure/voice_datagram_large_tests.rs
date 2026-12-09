//! Large packets retain their target socket; voice still uses DATAGRAM frames.
use super::*;

#[tokio::test]
async fn large_udp_packets_keep_both_directions_and_voice_alive() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let lab = Lab::new().await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let (mut data, driver) = open_with_endpoint(
            &lab.settings,
            address.ip().to_string(),
            address.port(),
            secure_channel::Transport::Udp,
            None,
            Some(CarrierChannel::MasqueQuic),
        )
        .await
        .unwrap();
        let connection = driver.quic.as_ref().unwrap();
        let mut buffer = vec![0; 65535];
        let mut original_peer = None;
        for size in [160, 1232, 1250, 1350, 1400, 8192, 160] {
            let before = connection.stats().frame_tx.datagram;
            let sent = vec![0x37; size];
            secure_channel::datagram::write(&mut data, &sent)
                .await
                .unwrap();
            let (n, peer) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], sent);
            assert_eq!(
                *original_peer.get_or_insert(peer),
                peer,
                "target socket changed"
            );
            // A small request can receive a large DNS/EDNS-style response.
            let reply = vec![0x91; if size == 160 { 1232 } else { size }];
            target.send_to(&reply, peer).await.unwrap();
            assert_eq!(
                secure_channel::datagram::read(&mut data)
                    .await
                    .unwrap()
                    .unwrap(),
                reply
            );
            if size <= 1200 {
                assert!(connection.stats().frame_tx.datagram > before);
            } else {
                assert_eq!(connection.stats().frame_tx.datagram, before);
            }
        }
        // A final voice echo proves the association survives large target packets.
        secure_channel::datagram::write(&mut data, &[0x52; 160])
            .await
            .unwrap();
        let (n, peer) = target.recv_from(&mut buffer).await.unwrap();
        target.send_to(&buffer[..n], peer).await.unwrap();
        assert_eq!(
            secure_channel::datagram::read(&mut data)
                .await
                .unwrap()
                .unwrap(),
            [0x52; 160]
        );
        drop((data, driver));
        lab.finish().await;
    })
    .await
    .expect("large UDP exchange deadline");
}

#[tokio::test]
async fn simultaneous_udp_targets_keep_separate_data_planes() {
    let lab = Lab::new().await;
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = other.local_addr().unwrap();
    let (a, b) = tokio::join!(
        open_with_endpoint(
            &lab.settings,
            lab.target.ip().to_string(),
            lab.target.port(),
            secure_channel::Transport::Udp,
            None,
            Some(CarrierChannel::MasqueQuic)
        ),
        open_with_endpoint(
            &lab.settings,
            address.ip().to_string(),
            address.port(),
            secure_channel::Transport::Udp,
            None,
            Some(CarrierChannel::MasqueQuic)
        ),
    );
    let (mut a, owner_a) = a.unwrap();
    let (mut b, owner_b) = b.unwrap();
    assert_ne!(
        owner_a.quic.as_ref().unwrap().stable_id(),
        owner_b.quic.as_ref().unwrap().stable_id()
    );
    let exchange = async {
        secure_channel::datagram::write(&mut a, b"target-a")
            .await
            .unwrap();
        secure_channel::datagram::write(&mut b, b"target-b")
            .await
            .unwrap();
        let mut buffer = [0; 128];
        let (n, peer) = other.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], b"target-b");
        other.send_to(b"only-b", peer).await.unwrap();
        assert_eq!(
            secure_channel::datagram::read(&mut a)
                .await
                .unwrap()
                .unwrap(),
            b"target-a"
        );
        assert_eq!(
            secure_channel::datagram::read(&mut b)
                .await
                .unwrap()
                .unwrap(),
            b"only-b"
        );
    };
    tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .unwrap();
    drop((a, b, owner_a, owner_b));
    lab.finish().await;
}
