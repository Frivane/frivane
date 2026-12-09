//! F20 stage 4, the relay side. On an egress without UDP checksum offload a
//! segmented (GSO) send fails with EIO; quinn-udp loses that batch and then
//! stops segmenting for the listening socket. Retry, version negotiation and
//! stateless resets are single datagrams, but the relay's handshake flight
//! (ServerHello, certificate chain, Finished) spans several datagrams, so the
//! first client after the relay starts lost it and waited one initial PTO
//! (~1 s) before the relay's listening socket stopped segmenting. The socket
//! is shared: whatever short-header datagram it sends first (1-RTT to one
//! client, a stateless reset; the gate's own tests send one before a
//! handshake batch), the next client's flight must not be the first
//! segmented batch.

use super::quic_server_endpoint_over;
use aegis_core::quic_segment_gate::testing::SegmentationRefusingSocket;
use quinn::AsyncUdpSocket as _;
use std::{net::SocketAddr, sync::Arc, time::Duration};

#[tokio::test]
async fn relay_handshake_flight_survives_an_egress_without_udp_segmentation_offload() {
    for retry in [false, true] {
        let relay = Relay::start(retry);
        let client = relay.client().await;
        assert_eq!(
            client.lost, 0,
            "retry={retry}: a segmented relay handshake flight was lost"
        );
        assert!(
            client.handshake < Duration::from_millis(500),
            "retry={retry}: handshake waited {:?}",
            client.handshake
        );
    }
}

/// CHG-2026-11-14-41 residual: the relay has already sent 1-RTT to a first
/// client, so its listening socket may segment again; a second client's
/// handshake flight must still not leave as one segmented batch.
#[tokio::test]
async fn a_later_client_handshake_flight_survives_after_the_relay_socket_sent_1rtt() {
    for retry in [false, true] {
        let relay = Relay::start(retry);
        let first = relay.client().await;
        first.echo(b"1").await;
        let second = relay.client().await;
        for (index, client) in [&first, &second].into_iter().enumerate() {
            assert_eq!(
                client.lost, 0,
                "retry={retry} client {index}: a segmented relay handshake flight was lost"
            );
            assert!(
                client.handshake < Duration::from_millis(500),
                "retry={retry} client {index}: handshake waited {:?}",
                client.handshake
            );
        }
    }
}

/// Pre-review P2: clients that arrive together, a few milliseconds apart, so
/// that some relay flights are built after another client already has 1-RTT.
#[tokio::test]
async fn concurrent_clients_lose_no_relay_handshake_flight() {
    for retry in [false, true] {
        let relay = Arc::new(Relay::start(retry));
        let mut clients = tokio::task::JoinSet::new();
        for index in 0..6u64 {
            let relay = relay.clone();
            clients.spawn(async move {
                tokio::time::sleep(Duration::from_millis(2 * index)).await;
                let client = relay.client().await;
                client.echo(b"1").await;
                client.handshake
            });
        }
        while let Some(handshake) = clients.join_next().await {
            let handshake = handshake.expect("client task");
            assert!(
                handshake < Duration::from_millis(500),
                "retry={retry}: a handshake waited {handshake:?}"
            );
        }
        assert_eq!(
            relay.socket.lost_batches(),
            0,
            "retry={retry}: a segmented relay handshake flight was lost"
        );
    }
}

/// Pre-review P3-3: after a real quinn handshake the relay segments 1-RTT
/// again. On this refusing socket its first multi-datagram echo is lost once,
/// the socket stops segmenting, and loss recovery with the measured RTT
/// delivers the echo well before an initial PTO.
#[tokio::test]
async fn a_relay_1rtt_batch_is_segmented_lost_once_and_recovered() {
    let relay = Relay::start(false);
    let client = relay.client().await;
    assert_eq!(client.lost, 0);
    assert_eq!(relay.socket.max_transmit_segments(), 10);
    let started = std::time::Instant::now();
    client.echo(&[0x5a; 16 * 1024]).await;
    let echoed = started.elapsed();
    assert_eq!(
        relay.socket.lost_batches(),
        1,
        "the relay did not segment 1-RTT"
    );
    assert_eq!(relay.socket.max_transmit_segments(), 1);
    assert!(
        echoed < Duration::from_millis(500),
        "1-RTT recovery took {echoed:?}"
    );
}

/// The relay's endpoint on a listening socket that, like quinn-udp on such an
/// egress, loses a segmented send and stops segmenting. The certificate names
/// many hosts, so the relay's handshake flight is several datagrams, as with
/// a real chain. With `retry` the relay first answers each client with a
/// stateless Retry, as its accept loop does for every unvalidated client.
/// Every connection echoes one bidirectional stream and stays open.
struct Relay {
    socket: Arc<SegmentationRefusingSocket>,
    addr: SocketAddr,
    roots: Arc<rustls::RootCertStore>,
    accepted: tokio::task::JoinHandle<()>,
}

/// One client of [`Relay`]: the segmented batches the relay lost during its
/// handshake (other clients' handshakes may overlap) and the handshake time.
struct Client {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    lost: usize,
    handshake: Duration,
}

impl Relay {
    fn start(retry: bool) -> Self {
        let names: Vec<String> = (0..64)
            .map(|index| format!("aegis-gso-fixture-{index:03}.relay.test"))
            .chain(["localhost".to_string()])
            .collect();
        let certified = rcgen::generate_simple_self_signed(names).expect("fixture cert");
        let cert = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let server_config =
            quinn::ServerConfig::with_single_cert(vec![cert.clone()], key).expect("relay TLS");
        let socket = SegmentationRefusingSocket::new(
            quinn::Runtime::wrap_udp_socket(
                &quinn::TokioRuntime,
                std::net::UdpSocket::bind("127.0.0.1:0").expect("relay bind"),
            )
            .expect("relay socket"),
        );
        let server = quic_server_endpoint_over(
            server_config,
            false,
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .expect("relay endpoint");
        let addr = server.local_addr().expect("relay address");
        let accepted = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                if retry && !incoming.remote_address_validated() {
                    incoming.retry().expect("stateless retry");
                    continue;
                }
                tokio::spawn(async move {
                    let conn = incoming.await.expect("relay handshake");
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let data = recv.read_to_end(64 * 1024).await.expect("client data");
                        send.write_all(&data).await.expect("relay 1-RTT echo");
                        send.finish().expect("relay stream finish");
                    }
                });
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).expect("fixture root");
        Self {
            socket,
            addr,
            roots: Arc::new(roots),
            accepted,
        }
    }

    /// A new client: its own socket and a fresh TLS context (another device
    /// has no session to resume, so the relay sends its whole certificate
    /// flight again).
    async fn client(&self) -> Client {
        let endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("client bind");
        let config =
            quinn::ClientConfig::with_root_certificates(self.roots.clone()).expect("client TLS");
        let lost_before = self.socket.lost_batches();
        let started = std::time::Instant::now();
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            endpoint
                .connect_with(config, self.addr, "localhost")
                .expect("start handshake"),
        )
        .await
        .expect("bounded handshake")
        .expect("client handshake");
        Client {
            _endpoint: endpoint,
            conn,
            lost: self.socket.lost_batches() - lost_before,
            handshake: started.elapsed(),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.accepted.abort();
    }
}

impl Client {
    /// `data` to the relay and back on one stream. The echo leaves after the
    /// relay confirmed the handshake and dropped its Handshake keys, as
    /// datagrams that start with a short header.
    async fn echo(&self, data: &[u8]) {
        let (mut send, mut recv) = self.conn.open_bi().await.expect("client stream");
        send.write_all(data).await.expect("client data");
        send.finish().expect("client stream finish");
        let echoed = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64 * 1024))
            .await
            .expect("bounded relay echo")
            .expect("relay echo");
        assert_eq!(echoed, data);
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"done");
    }
}
