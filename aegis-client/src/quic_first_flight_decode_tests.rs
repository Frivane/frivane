//! Independent test decoder over real UDP bytes, using our RFC9001 primitives.
use aegis_quic_boring::crypto::{
    initial::client_initial,
    keys::{AeadPacketKey, QuicHeaderKey},
    suite::Suite,
};
use bytes::BytesMut;
use quinn::crypto::{HeaderKey, PacketKey};

#[derive(Clone, Debug)]
pub enum Frame {
    Crypto(usize, Vec<u8>),
    Ping,
    Padding(usize),
    Close,
}

#[derive(Debug)]
pub struct Packet {
    pub datagram: usize,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub number: u64,
    pub width: usize,
    pub header: usize,
    pub plain: usize,
    pub frames: Vec<Frame>,
}

fn var(raw: &[u8], at: &mut usize) -> u64 {
    let width = 1usize << (raw[*at] >> 6);
    let mut value = u64::from(raw[*at] & 63);
    assert!(*at + width <= raw.len(), "truncated varint");
    for byte in &raw[*at + 1..*at + width] {
        value = (value << 8) | u64::from(*byte);
    }
    *at += width;
    let canonical = if value < 64 {
        1
    } else if value < 16384 {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    };
    assert_eq!(width, canonical, "noncanonical QUIC varint");
    value
}

#[cfg(feature = "chrome-like-quic")]
pub fn decode(raw: &[u8]) -> Packet {
    decode_inner(raw, false)
}

pub(super) fn decode_inner(raw: &[u8], trailing_zeros: bool) -> Packet {
    let datagram = raw.len();
    assert!(raw.len() >= 40 && raw[0] & 0xf0 == 0xc0, "not an Initial");
    assert_eq!(&raw[1..5], &[0, 0, 0, 1]);
    let mut at = 6;
    let dcid = raw[at..at + raw[5] as usize].to_vec();
    at += dcid.len();
    let len = raw[at] as usize;
    at += 1;
    let scid = raw[at..at + len].to_vec();
    at += len;
    let token_at = at;
    let token = var(raw, &mut at) as usize;
    assert_eq!(token, 0);
    assert_eq!(at - token_at, 1);
    let length_at = at;
    let length = var(raw, &mut at) as usize;
    assert_eq!(at - length_at, 2);
    if trailing_zeros {
        assert!(raw[at + length..].iter().all(|byte| *byte == 0));
    } else {
        assert_eq!(at + length, raw.len(), "coalesced/trailing bytes");
    }
    let raw = &raw[..at + length];
    let keys = client_initial(&dcid);
    let mut packet = raw.to_vec();
    QuicHeaderKey::new(Suite::Aes128Gcm, &keys.hp).decrypt(at, &mut packet);
    assert_eq!(packet[0] & 0xfc, 0xc0);
    let width = usize::from(packet[0] & 3) + 1;
    let number = packet[at..at + width]
        .iter()
        .fold(0, |n, b| n * 256 + u64::from(*b));
    let header = at + width;
    let mut payload = BytesMut::from(&packet[header..]);
    AeadPacketKey::new(Suite::Aes128Gcm, &keys.key, keys.iv)
        .decrypt(number, &packet[..header], &mut payload)
        .unwrap();
    let plain = payload.len();
    let mut frames = Vec::new();
    let mut at = 0;
    while at < payload.len() {
        match var(&payload, &mut at) {
            0 => {
                let mut n = 1;
                while at < payload.len() && payload[at] == 0 {
                    at += 1;
                    n += 1;
                }
                frames.push(Frame::Padding(n));
            }
            1 => frames.push(Frame::Ping),
            6 => {
                let off = var(&payload, &mut at) as usize;
                let len = var(&payload, &mut at) as usize;
                assert!(len > 0 && at + len <= payload.len());
                frames.push(Frame::Crypto(off, payload[at..at + len].to_vec()));
                at += len;
            }
            0x1c => {
                frames.push(Frame::Close);
                break;
            }
            other => panic!("unexpected first-flight frame {other}"),
        }
    }
    Packet {
        datagram,
        dcid,
        scid,
        number,
        width,
        header,
        plain,
        frames,
    }
}
