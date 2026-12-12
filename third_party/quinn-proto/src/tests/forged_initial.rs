//! A CONNECTION_CLOSE in an Initial proves nothing about the peer: its keys
//! follow from the connection ID in the clear client Initial (RFC 9001,
//! section 5.2). A connected client must not end on one.
use super::*;
use crate::{
    coding::BufMutExt as _,
    crypto::rustls::{initial_keys, initial_suite_from_provider},
    packet::{FixedLengthConnectionIdParser, Header, InitialHeader, PacketNumber, PartialDecode},
};
use rustls::quic::Version;

/// `CRYPTO_ERROR` with the alert `certificate_revoked`.
const REVOKED: u64 = 0x12c;

/// What an observer of `client_initial` can send in the server's name.
fn forge_close(client_initial: &[u8]) -> Vec<u8> {
    let (decode, _) = PartialDecode::new(
        client_initial.into(),
        &FixedLengthConnectionIdParser::new(8),
        crate::DEFAULT_SUPPORTED_VERSIONS,
        false,
    )
    .unwrap();
    let seen = decode.initial_header().unwrap();
    let suite = initial_suite_from_provider(&Arc::new(default_provider())).unwrap();
    let keys = initial_keys(Version::V1, seen.dst_cid, Side::Server, &suite);

    let mut packet = Vec::new();
    let encode = Header::Initial(InitialHeader {
        dst_cid: seen.src_cid,
        src_cid: ConnectionId::new(&[0x11; 8]),
        token: Bytes::new(),
        number: PacketNumber::U8(200),
        version: 1,
    })
    .encode(&mut packet);
    packet.write_var(0x1c);
    packet.write_var(REVOKED);
    packet.write_var(0x06);
    packet.write_var(0);
    packet.resize(packet.len() + 32 + keys.packet.local.tag_len(), 0);
    encode.finish(
        &mut packet,
        &*keys.header.local,
        Some((200, &*keys.packet.local)),
    );
    packet
}

/// Returns the client after the last server handshake datagram, with the
/// forged packet coalesced behind it, or in a datagram of its own.
fn connect_with_forgery(coalesced: bool) -> (Pair, ConnectionHandle) {
    let mut pair = Pair::default();
    let client = pair.begin_connect(client_config());
    pair.drive_client();
    let forged = forge_close(&pair.server.inbound[0].2);
    pair.drive_server();
    let last = pair.client.inbound.back_mut().expect("the server flight");
    if coalesced {
        last.2.extend_from_slice(&forged);
    } else {
        let at = last.0;
        pair.client
            .inbound
            .push_back((at, None, forged.as_slice().into()));
    }
    pair.drive();
    (pair, client)
}

#[test]
fn a_forged_initial_close_does_not_end_a_connected_client() {
    let _guard = subscribe();
    for coalesced in [true, false] {
        let (mut pair, client) = connect_with_forgery(coalesced);
        let mut connected = false;
        while let Some(event) = pair.client_conn_mut(client).poll() {
            match event {
                Event::Connected => connected = true,
                Event::ConnectionLost { reason } => {
                    panic!("coalesced {coalesced}: the forged close was believed: {reason}")
                }
                _ => {}
            }
        }
        assert!(connected, "coalesced {coalesced}: no handshake");
        assert!(!pair.client_conn_mut(client).is_closed());

        // The connection still carries data both ways.
        let server = pair.server.assert_accept();
        let stream = pair.client_streams(client).open(Dir::Uni).unwrap();
        pair.client_send(client, stream).write(b"alive").unwrap();
        pair.drive();
        assert!(!pair.server_conn_mut(server).is_closed());
        assert_eq!(
            pair.server_streams(server).accept(Dir::Uni),
            Some(stream),
            "coalesced {coalesced}"
        );
    }
}
