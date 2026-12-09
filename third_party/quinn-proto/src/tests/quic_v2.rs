//! RFC 9369 Appendix A and explicit version selection contracts.
use super::*;
use crate::crypto::ServerConfig as _;

const V2: u32 = 0x6b33_43cf;

#[test]
fn quic_v2_handshake_and_key_update() {
    let mut endpoint = EndpointConfig::default();
    endpoint.supported_versions(vec![1, V2]);
    let mut pair = Pair::new(Arc::new(endpoint), server_config());
    let mut client = client_config();
    client.version(V2);
    let (client, server) = pair.connect_with(client);
    pair.client_conn_mut(client).force_key_update();
    pair.server_conn_mut(server).force_key_update();
    pair.client_conn_mut(client).ping();
    pair.server_conn_mut(server).ping();
    pair.drive();
    assert!(!pair.client_conn_mut(client).is_closed());
    assert!(!pair.server_conn_mut(server).is_closed());
    assert!(!pair.client_conn_mut(client).is_handshaking());
    assert!(!pair.server_conn_mut(server).is_handshaking());
}

#[test]
fn quic_v2_requires_endpoint_opt_in() {
    let mut pair = Pair::default();
    let mut client = client_config();
    client.version(V2);
    assert_matches!(
        pair.client
            .connect(pair.time, client, pair.server.addr, "localhost"),
        Err(ConnectError::UnsupportedVersion)
    );
}

#[test]
fn quic_v2_rfc9369_server_initial_and_retry() {
    let crypto = server_crypto();
    let cid = ConnectionId::new(&hex!("8394c8f03e515708"));
    let keys = crypto.initial_keys(V2, &cid).expect("v2 Initial keys");
    let mut packet = hex!("d16b3343cf0008f067a5502a4262b50040750001").to_vec();
    packet.extend_from_slice(&hex!(
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739
         88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94
         0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00
         020304"
    ));
    packet.extend_from_slice(&[0; 16]);
    keys.packet.local.encrypt(1, &mut packet, 20);
    keys.header.local.encrypt(18, &mut packet);
    assert_eq!(
        packet,
        hex!(
            "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698
         baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17
         f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2
         c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8
         4bed8521e2e140"
        )
    );
    let retry = hex!("cf6b3343cf0008f067a5502a4262b5746f6b656e");
    assert_eq!(
        crypto.retry_tag(V2, &cid, &retry),
        hex!("c8646ce8bfe33952d955543665dcc7b6")
    );
}

#[test]
fn quic_v2_rfc9369_client_initial() {
    let cid = ConnectionId::new(&hex!("8394c8f03e515708"));
    let keys = server_crypto().initial_keys(V2, &cid).unwrap();
    let mut packet = hex!("d36b3343cf088394c8f03e5157080000449e00000002").to_vec();
    packet.extend_from_slice(&hex!(
        "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868
         04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578
         616d706c652e636f6dff01000100000a00080006001d00170018001000070005
         04616c706e000500050100000000003300260024001d00209370b2c9caa47fba
         baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400
         0d0010000e0403050306030203080408050806002d00020101001c0002400100
         3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000
         75300901100f088394c8f03e51570806048000ffff"
    ));
    packet.resize(1200, 0);
    keys.packet.remote.encrypt(2, &mut packet, 22);
    keys.header.remote.encrypt(18, &mut packet);
    let expected = include_str!("data/rfc9369-client-initial.hex");
    let expected: String = expected.split_whitespace().collect();
    assert_eq!(packet, hex_from_text(&expected));
}

fn hex_from_text(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn quic_v2_retry_handshake() {
    let mut endpoint = EndpointConfig::default();
    endpoint.supported_versions(vec![1, V2]);
    let mut pair = Pair::new(Arc::new(endpoint), server_config());
    pair.server.handle_incoming = Box::new(|incoming| {
        if incoming.remote_address_validated() {
            IncomingConnectionBehavior::Accept
        } else {
            IncomingConnectionBehavior::Retry
        }
    });
    let mut config = client_config();
    config.version(V2);
    let (client, server) = pair.connect_with(config);
    assert!(!pair.client_conn_mut(client).is_closed());
    assert!(!pair.server_conn_mut(server).is_closed());
}

#[test]
fn quic_v2_vn_is_terminal_unless_it_lists_chosen_version() {
    for offered in [&[1][..], &[1, V2][..]] {
        let mut config = EndpointConfig::default();
        config.supported_versions(vec![1, V2]);
        config.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
        let mut endpoint = Endpoint::new(Arc::new(config), None, true, None);
        let mut config = client_config();
        config.version(V2);
        let now = Instant::now();
        let remote = "[::2]:7890".parse().unwrap();
        let (_, mut connection) = endpoint.connect(now, config, remote, "localhost").unwrap();
        // Пустой DCID соответствует выбранному генератору CID клиента.
        let mut vn = hex!("80 00000000 00 04 00000000").to_vec();
        for version in offered {
            vn.extend_from_slice(&version.to_be_bytes());
        }
        let mut buf = Vec::new();
        let event = endpoint.handle(now, remote, None, None, vn.as_slice().into(), &mut buf);
        let Some(DatagramEvent::ConnectionEvent(_, event)) = event else {
            panic!("VN должен поступить в исходное соединение");
        };
        connection.handle_event(event);
        if offered.contains(&V2) {
            assert_matches!(connection.poll(), None);
            assert!(!connection.is_closed());
        } else {
            assert_matches!(connection.poll(), Some(Event::ConnectionLost {
                reason: ConnectionError::VersionMismatch,
            }));
            assert!(connection.is_closed());
            assert_matches!(connection.poll_transmit(now, 1, &mut buf), None);
        }
    }
}
