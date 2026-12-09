//! Live guards for every device identity constructor, including held NE keys.
//! Channel inventory and compatibility exceptions: docs/security/pq-channels.md.
use super::*;
use rustls::{CommonState, HandshakeKind, NamedGroup};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hybrid(state: &CommonState) {
    assert_eq!(
        state.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(state.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        state.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

#[tokio::test]
async fn pq_audit_all_device_constructors_and_datagram_exporters() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let f = tests::fixture();
        let roots = std::fs::read(&f.client.server_ca).unwrap();
        let cert = std::fs::read(&f.client.cert).unwrap();
        let private = Zeroizing::new(std::fs::read(&f.client.key).unwrap());
        let signing_key = provider()
            .key_provider
            .load_private_key(key(&f.client.key).unwrap())
            .unwrap();
        let clients = [
            ("file/device", Client::load(&f.client).unwrap()),
            (
                "captured/held",
                Client::from_captured_pem(&f.client, &roots, &cert, &private).unwrap(),
            ),
            (
                "external signer/macOS NE",
                Client::from_signing_key("inner.test", &roots, &cert, signing_key).unwrap(),
            ),
        ];
        let server = Server::load(&f.server).unwrap();
        for (constructor, client) in clients {
            let (c, s) = tokio::io::duplex(128 * 1024);
            let (c, s) = tokio::join!(client.connect(c), server.accept(s));
            let (mut c, mut s) = (c.unwrap(), s.unwrap());
            hybrid(c.get_ref().1);
            hybrid(s.get_ref().1);
            let label = b"EXPORTER-aegis-enrolled-udp-v1";
            let client_key = c
                .get_ref()
                .1
                .export_keying_material([0; 64], label, None)
                .unwrap();
            let server_key = s
                .get_ref()
                .1
                .export_keying_material([0; 64], label, None)
                .unwrap();
            assert!(
                client_key == server_key,
                "{constructor}: inner TLS exporter"
            );
            let other = c
                .get_ref()
                .1
                .export_keying_material([0; 64], b"different context", None)
                .unwrap();
            assert!(client_key != other, "exporter labels separate keys");
            // Reliable overflow uses framing inside this very TLS connection.
            datagram::write(&mut c, b"overflow").await.unwrap();
            assert_eq!(datagram::read(&mut s).await.unwrap().unwrap(), b"overflow");
            s.write_all(b"ok").await.unwrap();
            s.flush().await.unwrap();
            let mut reply = [0; 2];
            c.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
            println!("{constructor}: X25519MLKEM768, fresh TLS 1.3, exporter and overflow passed");
        }
    })
    .await
    .expect("bounded device KX audit");
}

#[test]
fn pq_audit_malformed_hybrid_share_is_fatal_without_classical_retry() {
    let f = tests::fixture();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let mut client = rustls::ClientConnection::new(client.config, client.server_name).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    // Locate the hybrid's key_share entry (group + length), then make its
    // declared length impossible. Keep the classical sibling share intact.
    let needle = [0x11, 0xec, 0x04, 0xc0];
    let at = hello
        .windows(4)
        .position(|w| w == needle)
        .expect("hybrid client share");
    hello[at + 2..at + 4].copy_from_slice(&0xffff_u16.to_be_bytes());
    let mut server = rustls::ServerConnection::new(server.config.clone()).unwrap();
    server.read_tls(&mut hello.as_slice()).unwrap();
    assert!(server.process_new_packets().is_err());
    assert!(server.negotiated_key_exchange_group().is_none());
}
