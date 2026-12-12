//! One source must not be able to occupy the whole forwarder.
use super::*;

const WAIT: Duration = Duration::from_secs(3);

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 64];
    let (size, peer) = tokio::time::timeout(WAIT, socket.recv_from(&mut buffer))
        .await
        .expect("datagram deadline")
        .unwrap();
    (buffer[..size].to_vec(), peer)
}

/// One full round trip through the hop and one more datagram, after which
/// the client has proven that it receives replies.
async fn prove(client: &UdpSocket, entry: SocketAddr, exit: &UdpSocket) {
    client.send_to(b"hello", entry).await.unwrap();
    let (_, upstream) = receive(exit).await;
    exit.send_to(b"reply", upstream).await.unwrap();
    assert_eq!(receive(client).await.0, b"reply");
    client.send_to(b"proof", entry).await.unwrap();
    assert_eq!(receive(exit).await, (b"proof".to_vec(), upstream));
}

#[tokio::test]
async fn first_hop_table_full_of_silent_sources_admits_a_new_client() {
    let exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let limits = Limits {
        max_udp_associations: 4,
        max_udp_associations_per_prefix: Some(4),
        ..Limits::default()
    };
    let (entry, task) = forwarder(exit.local_addr().unwrap(), limits).await;
    let settled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    prove(&settled, entry, &exit).await;
    // Like forged sources: one datagram each and no reaction to anything.
    let mut silent = Vec::new();
    for _ in 0..3 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(b"flood", entry).await.unwrap();
        assert_eq!(receive(&exit).await.0, b"flood");
        silent.push(socket);
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    let newcomer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    prove(&newcomer, entry, &exit).await;
    // The settled client kept its association, so its upstream is the same.
    settled.send_to(b"still here", entry).await.unwrap();
    let (bytes, upstream) = receive(&exit).await;
    assert_eq!(bytes, b"still here");
    exit.send_to(b"answer", upstream).await.unwrap();
    assert_eq!(receive(&settled).await.0, b"answer");
    task.abort();
}

#[tokio::test]
async fn first_hop_tcp_bounds_one_source_below_the_total() {
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let limits = Limits {
        max_tcp_connections: 8,
        ..Limits::default()
    };
    let (entry, task) = forwarder(exit.local_addr().unwrap(), limits).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let client = TcpStream::connect(entry).await.unwrap();
        let accepted = tokio::time::timeout(WAIT, exit.accept()).await.unwrap();
        held.push((client, accepted.unwrap().0));
    }
    let mut refused = TcpStream::connect(entry).await.unwrap();
    let closed = tokio::time::timeout(WAIT, refused.read(&mut [0]))
        .await
        .expect("the third connection of one source is closed");
    assert!(matches!(closed, Ok(0) | Err(_)));
    // A finished connection returns its slot to the source.
    held.pop();
    for _ in 0..100 {
        let _client = TcpStream::connect(entry).await.unwrap();
        if let Ok(accepted) = tokio::time::timeout(Duration::from_millis(30), exit.accept()).await {
            accepted.unwrap();
            task.abort();
            return;
        }
    }
    panic!("the slot was not returned");
}

#[tokio::test]
async fn first_hop_rejects_a_source_limit_above_the_total() {
    let fleet = fleet("127.0.0.1:9".parse().unwrap());
    for bad in [
        Limits {
            max_tcp_connections: 8,
            max_tcp_connections_per_source: Some(9),
            ..Limits::default()
        },
        Limits {
            max_udp_associations_per_prefix: Some(0),
            ..Limits::default()
        },
    ] {
        let listen = "127.0.0.1:0".parse().unwrap();
        assert!(Forwarder::bind(&fleet, "entry", listen, bad, now())
            .await
            .is_err());
    }
}
