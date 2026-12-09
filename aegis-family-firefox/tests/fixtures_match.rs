//! The Firefox 160 profile against the raw phase-0 fixtures: every TCP
//! ClientHello and every HTTP/2 client stream. QUIC Initials are encrypted;
//! their decrypted checks live in scripts/qa/firefox-fingerprint.

use aegis_browser_profile::{parse_profile, ExtSlot, ExtensionOrder};
use aegis_family_firefox::FIREFOX_160_TOML;

const TCP_SNI: &str = include_str!("../fixtures/firefox-160.0-tcp-clienthellos-sni.hex");
const TCP_IP: &str = include_str!("../fixtures/firefox-160.0-tcp-clienthellos-ip.hex");
const H2: &str = include_str!("../fixtures/firefox-160.0-h2-client-streams.hex");
const QUIC: &str = include_str!("../fixtures/firefox-160.0-quic-initial-datagrams.hex");

fn records(text: &str) -> Vec<Vec<u8>> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            (0..l.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&l[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// (cipher suites, extensions) of a single-record ClientHello.
fn hello(record: &[u8]) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
    let body = &record[5 + 4..];
    let mut at = 2 + 32;
    at += 1 + body[at] as usize;
    let cs_len = u16_at(body, at) as usize;
    let ciphers = (0..cs_len / 2)
        .map(|i| u16_at(body, at + 2 + 2 * i))
        .collect();
    at += 2 + cs_len;
    at += 1 + body[at] as usize;
    let end = at + 2 + u16_at(body, at) as usize;
    at += 2;
    let mut exts = Vec::new();
    while at < end {
        let (kind, len) = (u16_at(body, at), u16_at(body, at + 2) as usize);
        exts.push((kind, body[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    (ciphers, exts)
}

#[test]
fn every_tcp_hello_matches_the_profile() {
    let p = parse_profile(FIREFOX_160_TOML).unwrap();
    let ExtensionOrder::Fixed(slots) = &p.tls.hello.extension_order else {
        panic!("fixed order")
    };
    let order: Vec<u16> = slots
        .iter()
        .map(|s| match s {
            ExtSlot::Id(id) => *id,
            _ => panic!(),
        })
        .collect();
    let sni = records(TCP_SNI);
    let ip = records(TCP_IP);
    assert_eq!((sni.len(), ip.len()), (10, 1));
    for (with_sni, record) in sni
        .iter()
        .map(|r| (true, r))
        .chain(ip.iter().map(|r| (false, r)))
    {
        let (ciphers, exts) = hello(record);
        assert_eq!(ciphers.len(), 3 + p.tls.hello.tls12_ciphers.len());
        let ids: Vec<u16> = exts.iter().map(|(k, _)| *k).collect();
        let expected: Vec<u16> = order
            .iter()
            .copied()
            .filter(|id| with_sni || *id != 0)
            .collect();
        assert_eq!(ids, expected);
        let body = |id: u16| exts.iter().find(|(k, _)| *k == id).unwrap().1.clone();
        let sigs: Vec<u16> = (0..(body(0x000d).len() - 2) / 2)
            .map(|i| u16_at(&body(0x000d), 2 + 2 * i))
            .collect();
        assert_eq!(sigs, p.tls.hello.signature_algorithms);
        assert_eq!(
            body(0x001c),
            p.tls.hello.record_size_limit.unwrap().to_be_bytes()
        );
        let shares = body(0x0033);
        let mut at = 2;
        let mut groups = Vec::new();
        let mut keys = Vec::new();
        while at < shares.len() {
            let len = u16_at(&shares, at + 2) as usize;
            groups.push(u16_at(&shares, at));
            keys.push(shares[at + 4..at + 4 + len].to_vec());
            at += 4 + len;
        }
        assert_eq!(groups, [0x11ec, 0x001d, 0x0017]);
        assert_eq!(
            &keys[0][keys[0].len() - 32..],
            &keys[1][..],
            "X25519 key shared with hybrid"
        );
        let ech = body(0xfe0d);
        assert_eq!(ech.len(), 282);
        assert!(matches!(u16_at(&ech, 3), 0x0001 | 0x0003));
    }
}

#[test]
fn every_h2_stream_matches_the_profile() {
    let p = parse_profile(FIREFOX_160_TOML).unwrap();
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let streams = records(H2);
    assert_eq!(streams.len(), 11);
    for stream in &streams {
        assert!(stream.starts_with(preface));
        let mut at = preface.len();
        let mut frames = Vec::new();
        while at < stream.len() {
            let len = (u32::from(stream[at]) << 16 | u32::from(u16_at(stream, at + 1))) as usize;
            let sid = u32::from_be_bytes(stream[at + 5..at + 9].try_into().unwrap()) & 0x7fff_ffff;
            frames.push((
                stream[at + 3],
                stream[at + 4],
                sid,
                stream[at + 9..at + 9 + len].to_vec(),
            ));
            at += 9 + len;
        }
        let settings: Vec<(u16, u32)> = frames[0]
            .3
            .chunks(6)
            .map(|c| {
                (
                    u16_at(c, 0),
                    u32::from_be_bytes(c[2..6].try_into().unwrap()),
                )
            })
            .collect();
        assert_eq!(settings, p.http2.settings);
        assert_eq!(
            u32::from_be_bytes(frames[1].3[..4].try_into().unwrap()),
            p.http2.connection_window_increment
        );
        for (i, f) in frames.iter().enumerate().filter(|(_, f)| f.0 == 1) {
            assert!(f.2 >= p.http2.first_stream_id && f.2 % 2 == 1);
            assert_eq!(f.3[..4], [0, 0, 0, 0], "non-exclusive, dependency 0");
            assert!(matches!(f.3[4], 41 | 21));
            let wu = &frames[i + 1];
            assert_eq!(
                (wu.0, wu.2),
                (8, f.2),
                "stream WINDOW_UPDATE follows HEADERS"
            );
            assert_eq!(
                u32::from_be_bytes(wu.3[..4].try_into().unwrap()),
                p.http2.stream_window_increment.unwrap()
            );
        }
    }
}

#[test]
fn every_quic_datagram_has_the_profile_size_and_cid_lengths() {
    let p = parse_profile(FIREFOX_160_TOML).unwrap();
    let datagrams = records(QUIC);
    assert_eq!(datagrams.len(), 22);
    for d in &datagrams {
        assert_eq!(d.len(), usize::from(p.quic.initial.datagram_size));
        let dcid = d[5] as usize;
        assert!((8..=20).contains(&dcid));
        assert_eq!(d[6 + dcid], p.quic.initial.scid_len);
    }
    // Without SNI the first packet fills its datagram (spec §3); every other
    // datagram ends in the zero padding written after the packet.
    let zero_tail = datagrams.iter().filter(|d| *d.last().unwrap() == 0).count();
    assert!(
        zero_tail >= datagrams.len() - 1,
        "zero padding after the packet"
    );
}
