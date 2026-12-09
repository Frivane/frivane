//! Loopback model of TCP retransmission blocking an entire outer connection.
//! Freeze begins only after both authenticated application flows exchanged data.
//! It models the delivery gap, not a radio link or packet-loss percentage.
use super::*;

async fn voice_round(
    outbound: &mpsc::Sender<Vec<u8>>,
    incoming: &mut mpsc::Receiver<UdpPacket>,
    sequence: u8,
) -> bool {
    outbound.send(vec![sequence; 160]).await.unwrap();
    tokio::time::timeout(Duration::from_millis(300), incoming.recv())
        .await
        .ok()
        .flatten()
        .is_some_and(|packet| packet.payload == vec![sequence; 160])
}

#[test]
fn voice_udp_survives_tcp_delivery_gap() {
    let f = fixture(Target::Echo);
    f.runtime.block_on(async {
        let services = f.services.clone();
        let settings = f.settings.clone();
        let (mut app, local) = loopback().await;
        let tcp =
            tokio::spawn(
                async move { services.tcp(local, &settings, "echo.test".into(), 7).await },
            );
        app.write_all(b"ready").await.unwrap();
        let mut reply = [0; 5];
        tokio::time::timeout(Duration::from_secs(5), app.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"ready");
        let services = f.services.clone();
        let settings = f.settings.clone();
        let (outbound, out_rx) = mpsc::channel(8);
        let (in_tx, mut incoming) = mpsc::channel(8);
        let udp = tokio::spawn(async move {
            services
                .udp_flow(&settings, "192.0.2.7", 3478, out_rx, in_tx)
                .await
        });
        // Establishment has a separate generous budget; the voice deadline
        // applies only to the already live channel below.
        outbound.send(vec![0; 160]).await.unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(5), incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.payload, vec![0; 160]);
        // Connection 0 is PolicyAck; connection 1 carries the TCP flow.
        f.relay.freeze(1);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !f.relay.connection(1).is_frozen() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        app.write_all(b"delayed").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), app.read_u8())
                .await
                .is_err()
        );
        let delivered = voice_round(&outbound, &mut incoming, 1).await;
        // Always terminate and join every worker, including on the RED path.
        f.gate.stop_async(Duration::from_secs(2)).await.unwrap();
        drop(outbound);
        let _ = tcp.await.unwrap();
        let _ = udp.await.unwrap();
        assert_eq!(f.gate.flows(), 0);
        assert_eq!(f.gate.tasks_left(), 0);
        assert_eq!(
            delivered,
            cfg!(feature = "udp-flow-isolation"),
            "UDP shared the stalled TCP delivery queue"
        );
    });
}

#[cfg(feature = "udp-flow-isolation")]
#[test]
fn voice_udp_isolation_preserves_session_custody_and_memory_budget() {
    let f = fixture(Target::Echo);
    let pools = f.services.pool.as_ref().unwrap();
    let tcp = pools.for_transport(Transport::Tcp);
    let udp = pools.for_transport(Transport::Udp);
    assert!(
        !Arc::ptr_eq(tcp, udp),
        "UDP must not use a TCP flow connection"
    );
    assert!(Arc::ptr_eq(tcp.gate(), udp.gate()));
    assert!(Arc::ptr_eq(tcp.limiter(), udp.limiter()));
    assert!(Arc::ptr_eq(tcp.crypto(), udp.crypto()));
    assert!(Arc::ptr_eq(tcp.window(), udp.window()));
    assert_eq!(tcp.peer(), udp.peer());
    assert_eq!(tcp.interface(), udp.interface());
}

#[cfg(feature = "udp-quic-datagram")]
#[path = "held_relay_udp_fallback_tests.rs"]
mod fallback;
