//! Synthetic, non-secret QUIC/H3 packets for the CHG88 causal RED/GREEN.

use super::*;
use aegis_quic_boring::crypto::initial::{client_initial, server_initial};
use aegis_quic_boring::crypto::keys::{keys_from_secret, AeadPacketKey, QuicHeaderKey};
use aegis_quic_boring::crypto::suite::Suite;
use quinn_proto::crypto::{HeaderKey, PacketKey};

#[cfg(target_os = "linux")]
#[test]
fn raw_keylog_process_disables_core_and_ptrace_before_read() {
    custody::test_secret_process_hardening();
}

const ORIGINAL_DCID: &[u8] = b"origcid1";
const SERVER_CID: &[u8] = b"server01";
const PEER_PORT: u16 = 54321;
const RELAY_PORT: u16 = 4433;
const CLIENT_SECRET: [u8; 32] = [0x42; 32];
const SERVER_SECRET: [u8; 32] = [0x43; 32];
const RANDOM: [u8; 32] = [0x11; 32];
const DECODER_SHA: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn varint(value: usize) -> Vec<u8> {
    if value < 64 {
        vec![value as u8]
    } else {
        assert!(value < 16384);
        vec![0x40 | ((value >> 8) as u8), value as u8]
    }
}

fn hello() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend(RANDOM);
    body.push(0); // session ID
    body.extend([0, 2, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend([1, 0]); // null compression
    let mut exts = vec![0, 16, 0, 5, 0, 3, 2, b'h', b'3'];
    exts.extend([0, 57, 0, 3, 1, 1, 1]); // bounded QUIC TP body
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    let mut out = vec![1, 0, 0, body.len() as u8];
    out.extend(body);
    out
}

fn initial(client: bool) -> Vec<u8> {
    let mut plain = if client {
        let message = hello();
        let mut crypto = vec![0x06, 0]; // CRYPTO offset zero
        crypto.extend(varint(message.len()));
        crypto.extend(message);
        crypto
    } else {
        // The selected server Initial must authenticate a CRYPTO frame before
        // its source CID can bind the later client 1-RTT packets.
        vec![0x06, 0, 4, 2, 0, 0, 0]
    };
    while plain.len() < 32 {
        plain.push(0);
    }
    let material = if client {
        client_initial(ORIGINAL_DCID)
    } else {
        server_initial(ORIGINAL_DCID)
    };
    let packet_key = AeadPacketKey::new(Suite::Aes128Gcm, &material.key, material.iv);
    let header_key = QuicHeaderKey::new(Suite::Aes128Gcm, &material.hp);
    let mut packet = vec![0xc0, 0, 0, 0, 1];
    if client {
        packet.push(ORIGINAL_DCID.len() as u8);
        packet.extend(ORIGINAL_DCID);
        packet.push(0); // Chrome zero-length source CID
    } else {
        packet.push(0); // reply to zero source CID
        packet.push(SERVER_CID.len() as u8);
        packet.extend(SERVER_CID);
    }
    packet.push(0); // token length
    packet.extend(varint(1 + plain.len() + packet_key.tag_len()));
    let pn_offset = packet.len();
    packet.push(1);
    let header_len = packet.len();
    packet.extend(plain);
    packet.extend(vec![0; packet_key.tag_len()]);
    packet_key.encrypt(1, &mut packet, header_len);
    header_key.encrypt(pn_offset, &mut packet);
    packet
}

fn stream(id: u8, data: &[u8], fin: bool) -> Vec<u8> {
    assert!(data.len() < 64);
    let mut frame = vec![if fin { 0x0b } else { 0x0a }, id, data.len() as u8];
    frame.extend(data);
    frame
}

fn short(client: bool, fin: bool, request_byte: u8) -> Vec<u8> {
    let mut plain = Vec::new();
    if client {
        plain.extend(stream(2, &[0, 4, 2, 1, 1], false));
        plain.extend(stream(6, &[2], false));
        plain.extend(stream(10, &[3], false));
        let mut request = vec![1, 11, 0, 0, 0xd4, 0x51, 6];
        request.extend(b"/short");
        request.extend([0, 32]);
        request.extend([request_byte; 32]);
        plain.extend(stream(0, &request, fin));
    } else {
        let mut response = vec![1, 3, 0, 0, 0xd9, 0, 32];
        response.extend([0x11; 32]);
        plain.extend(stream(0, &response, fin));
    }
    let cid = if client { SERVER_CID } else { b"" };
    let secret = if client {
        &CLIENT_SECRET
    } else {
        &SERVER_SECRET
    };
    let (packet_key, header_key) = keys_from_secret(Suite::Aes128Gcm, secret);
    let mut packet = vec![0x41];
    packet.extend(cid);
    packet.extend([0, 2]);
    let header_len = packet.len();
    packet.extend(plain);
    packet.extend([0; 16]);
    packet_key.encrypt(2, &mut packet, header_len);
    header_key.encrypt(1 + cid.len(), &mut packet);
    packet
}

fn frame(source: u16, destination: u16, payload: &[u8]) -> Vec<u8> {
    let mut ethernet = vec![0; 12];
    ethernet.extend([0x08, 0]);
    let total = 20 + 8 + payload.len();
    let mut ipv4 = vec![0x45, 0];
    ipv4.extend((total as u16).to_be_bytes());
    ipv4.extend([0, 0, 0, 0, 64, 17, 0, 0]);
    ipv4.extend([10, 0, 0, 1, 10, 0, 0, 1]);
    ethernet.extend(ipv4);
    ethernet.extend(source.to_be_bytes());
    ethernet.extend(destination.to_be_bytes());
    ethernet.extend(((8 + payload.len()) as u16).to_be_bytes());
    ethernet.extend([0, 0]);
    ethernet.extend(payload);
    ethernet
}

fn pcap(fin: bool, request_byte: u8) -> Vec<u8> {
    let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    bytes.extend([0; 8]);
    bytes.extend(65535u32.to_le_bytes());
    bytes.extend(1u32.to_le_bytes());
    for (source, destination, packet) in [
        (PEER_PORT, RELAY_PORT, initial(true)),
        (RELAY_PORT, PEER_PORT, initial(false)),
        (PEER_PORT, RELAY_PORT, short(true, fin, request_byte)),
        (RELAY_PORT, PEER_PORT, short(false, fin, request_byte)),
    ] {
        let record = frame(source, destination, &packet);
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend((record.len() as u32).to_le_bytes());
        bytes.extend((record.len() as u32).to_le_bytes());
        bytes.extend(record);
    }
    bytes
}

fn keylog() -> Vec<u8> {
    format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex::encode(RANDOM),
        hex::encode(CLIENT_SECRET),
        hex::encode(RANDOM),
        hex::encode(SERVER_SECRET)
    )
    .into_bytes()
}

fn post() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "alpn": "h3", "method": "POST", "path": "/short",
        "peer_port": PEER_PORT, "dcid": hex::encode(ORIGINAL_DCID),
        "request_bytes": 32, "response_finished": true,
        "real_network_claim": false
    }))
    .unwrap()
}

#[test]
fn exact_synthetic_held_pcap_and_keylog_yield_unqualified_digest_claim() {
    let claim =
        decode_selected(&pcap(true, 0), &keylog(), &post(), RELAY_PORT, DECODER_SHA).unwrap();
    assert_eq!(claim["schema"], "aegis_h3_decoded_claim_v1");
    assert_eq!(claim["qualified"], false);
    assert_eq!(claim["independently_verified"], false);
    assert_eq!(claim["dcid"], hex::encode(ORIGINAL_DCID));
    let serialized = claim.to_string();
    assert!(!serialized.contains(&hex::encode(CLIENT_SECRET)));
    assert!(!serialized.contains("1111111111111111"));
}

#[test]
fn synthetic_server_initial_authenticates_zero_client_cid() {
    let server = decode_server_initial(&initial(false), ORIGINAL_DCID, b"").unwrap();
    assert_eq!(server.scid, SERVER_CID);
    assert!(server.dcid.is_empty());
}

#[test]
fn synthetic_truncated_or_foreign_evidence_refuses() {
    let bytes = pcap(true, 0);
    assert!(decode_selected(&bytes[..24], &keylog(), &post(), RELAY_PORT, DECODER_SHA).is_err());
    assert!(decode_selected(&bytes, b"", &post(), RELAY_PORT, DECODER_SHA).is_err());
    assert!(decode_selected(&bytes, &keylog(), &post(), RELAY_PORT + 1, DECODER_SHA).is_err());
    let foreign = serde_json::to_vec(&json!({
        "alpn": "h3", "method": "POST", "path": "/short",
        "peer_port": PEER_PORT, "dcid": "deadbeef",
        "request_bytes": 32, "response_finished": true,
        "real_network_claim": false
    }))
    .unwrap();
    assert!(decode_selected(&bytes, &keylog(), &foreign, RELAY_PORT, DECODER_SHA).is_err());
    assert!(decode_selected(&pcap(false, 0), &keylog(), &post(), RELAY_PORT, DECODER_SHA).is_err());
    // The real Chrome page sends new Uint8Array(32): 0x11 request bytes are foreign.
    assert!(decode_selected(
        &pcap(true, 0x11),
        &keylog(),
        &post(),
        RELAY_PORT,
        DECODER_SHA
    )
    .is_err());
    let mut corrupt = bytes;
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(decode_selected(&corrupt, &keylog(), &post(), RELAY_PORT, DECODER_SHA).is_err());
}
