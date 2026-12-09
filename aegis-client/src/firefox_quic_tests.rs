//! Fingerprints from real applied client UDP bytes, compared with phase-0.
use super::*;
use crate::quic_first_flight_decode_tests as decode;
use aegis_browser_catalog::firefox_lab::FIREFOX_160_LAB_ID;
use decode::{Frame, Packet};
use std::collections::BTreeMap;

fn fixtures() -> Vec<(bool, Vec<Packet>)> {
    let mut groups: Vec<(bool, Vec<Packet>)> = Vec::new();
    for line in
        include_str!("../../aegis-family-firefox/fixtures/firefox-160.0-quic-initial-datagrams.hex")
            .lines()
    {
        if line.starts_with("# connection") {
            groups.push((line.ends_with("sni"), Vec::new()));
        }
        if !line.starts_with('#') && !line.trim().is_empty() {
            groups
                .last_mut()
                .unwrap()
                .1
                .push(decode::decode_inner(&hex::decode(line).unwrap(), true));
        }
    }
    groups
}
fn reassemble(packets: &[Packet]) -> Option<Vec<u8>> {
    let mut bytes = BTreeMap::new();
    for p in packets {
        for f in &p.frames {
            if let Frame::Crypto(offset, data) = f {
                for (i, b) in data.iter().enumerate() {
                    if let Some(old) = bytes.insert(offset + i, *b) {
                        assert_eq!(old, *b);
                    }
                }
            }
        }
    }
    let len = 4
        + usize::from(*bytes.get(&1)?) * 65536
        + usize::from(*bytes.get(&2)?) * 256
        + usize::from(*bytes.get(&3)?);
    (0..len).map(|i| bytes.get(&i).copied()).collect()
}
fn u16_at(b: &[u8], at: usize) -> usize {
    u16::from_be_bytes([b[at], b[at + 1]]) as usize
}
fn extensions(hello: &[u8]) -> (Vec<u8>, Vec<(usize, Vec<u8>)>) {
    let mut prefix = hello[..38].to_vec();
    prefix[6..38].fill(0);
    let mut at = 38;
    assert_eq!(hello[at], 0, "QUIC session ID");
    at += 1;
    let suites = u16_at(hello, at);
    at += 2 + suites;
    at += 1 + hello[at] as usize;
    prefix.extend_from_slice(&hello[38..at]);
    let end = at + 2 + u16_at(hello, at);
    at += 2;
    assert_eq!(end, hello.len());
    let mut out = Vec::new();
    while at < end {
        let id = u16_at(hello, at);
        let len = u16_at(hello, at + 2);
        at += 4;
        out.push((id, hello[at..at + len].to_vec()));
        at += len;
    }
    (prefix, out)
}
fn sni(hello: &[u8]) -> Option<String> {
    extensions(hello)
        .1
        .into_iter()
        .find(|(id, _)| *id == 0)
        .map(|(_, b)| String::from_utf8(b[5..].to_vec()).unwrap())
}
fn var(input: &mut &[u8]) -> u64 {
    let n = 1 << (input[0] >> 6);
    let mut value = u64::from(input[0] & 63);
    for b in &input[1..n] {
        value = value * 256 + u64::from(*b);
    }
    *input = &input[n..];
    value
}
fn normalize_tp(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut input = raw;
    let mut ids = Vec::new();
    while !input.is_empty() {
        let before = input;
        let id = var(&mut input);
        let len = var(&mut input) as usize;
        let header = before.len() - input.len();
        let mut body = input[..len].to_vec();
        if id == 15 {
            assert_eq!(len, 3);
            body.fill(0);
        }
        if id == 17 {
            assert_eq!(len, 16);
            let grease = u32::from_be_bytes(body[4..8].try_into().unwrap());
            assert_eq!(grease & 0x0f0f0f0f, 0x0a0a0a0a);
            body[4..8].fill(0);
        }
        ids.push(id);
        out.extend(&before[..header]);
        out.extend(body);
        input = &input[len..];
    }
    assert_eq!(
        ids,
        [1, 4, 5, 6, 7, 8, 9, 11, 14, 15, 17, 29, 0xff02de1a, 32]
    );
    out
}
fn normalize(hello: &[u8]) -> (Vec<u8>, Vec<(usize, Vec<u8>)>) {
    let (prefix, mut exts) = extensions(hello);
    assert_eq!(
        exts[exts.len() - 2..]
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        [57, 0xfe0d]
    );
    for (id, body) in &mut exts {
        match *id {
            51 => {
                let mut at = 2;
                let mut keys = Vec::new();
                while at < body.len() {
                    let len = u16_at(body, at + 2);
                    keys.push(body[at + 4..at + 4 + len].to_vec());
                    body[at + 4..at + 4 + len].fill(0);
                    at += 4 + len;
                }
                assert_eq!(keys.len(), 3);
                assert_eq!(&keys[0][keys[0].len() - 32..], &keys[1]);
            }
            57 => *body = normalize_tp(body),
            0xfe0d => {
                assert!(matches!(u16_at(body, 3), 1 | 3));
                body[3..5].copy_from_slice(&1u16.to_be_bytes());
                body[5] = 0;
                let len = u16_at(body, 6);
                body[8..8 + len].fill(0);
                let payload = u16_at(body, 8 + len);
                assert_eq!(body.len(), 10 + len + payload);
                body[10 + len..].fill(0);
            }
            _ => {}
        }
    }
    exts.sort_by_key(|(id, _)| *id);
    (prefix, exts)
}
fn layout(packets: &[Packet], hello_len: usize, has_sni: bool) {
    assert_eq!(packets.len(), 2);
    let first = packets[0].number;
    assert!((1..=1024).contains(&first));
    let mut ranges = Vec::new();
    for (n, p) in packets.iter().enumerate() {
        assert_eq!(p.number, first + n as u64);
        assert_eq!(p.datagram, 1252);
        assert!((8..=20).contains(&p.dcid.len()));
        assert_eq!(p.scid.len(), 3);
        assert!(p.width <= 2);
        assert!(p.header + p.plain + 16 <= 1252);
        for frame in &p.frames {
            match frame {
                Frame::Crypto(off, data) => ranges.push((*off, data.len())),
                Frame::Padding(n) => panic!("PADDING frame ({n} bytes) in first flight"),
                Frame::Ping | Frame::Close => panic!("non-CRYPTO frame in first flight"),
            }
        }
    }
    assert_eq!(packets[0].scid, packets[1].scid);
    assert_eq!(packets[0].dcid, packets[1].dcid);
    if has_sni {
        assert_eq!(packets[0].frames.len(), 2);
        assert_eq!(ranges[0].0 + ranges[0].1, hello_len);
        assert_eq!(ranges[1].0, 0);
        assert_eq!(ranges[1].1, ranges[2].0);
        let mut next = ranges[1].1;
        for (off, len) in &ranges[2..] {
            assert_eq!(*off, next);
            next += len;
        }
        assert_eq!(next, ranges[0].0);
    } else {
        assert_eq!(ranges[0].0, 0);
        assert_eq!(ranges[0].1, ranges[1].0);
        assert_eq!(ranges[1].0 + ranges[1].1, hello_len);
    }
}

#[tokio::test]
async fn firefox_applied_initial_matches_every_capture() {
    let cert = rcgen::generate_simple_self_signed(vec!["outer.invalid".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = FirefoxLabClient::new(FIREFOX_160_LAB_ID, true, roots).unwrap();
    let captures = fixtures();
    assert_eq!(captures.len(), 11);
    for has_sni in [true, false] {
        let examples = captures
            .iter()
            .filter(|(sni, _)| *sni == has_sni)
            .collect::<Vec<_>>();
        let expected = reassemble(&examples[0].1).unwrap();
        let name = sni(&expected).unwrap_or_else(|| "127.0.0.1".into());
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = client
            .quic_endpoint("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let connecting = endpoint.connect(sink.local_addr().unwrap(), &name).unwrap();
        let mut packets = Vec::new();
        let mut raw = [0; 4096];
        while reassemble(&packets).is_none() {
            let n = tokio::time::timeout(std::time::Duration::from_secs(3), sink.recv(&mut raw))
                .await
                .unwrap()
                .unwrap();
            packets.push(decode::decode_inner(&raw[..n], true));
        }
        let actual = reassemble(&packets).unwrap();
        layout(&packets, actual.len(), has_sni);
        for (_, packets) in examples {
            let expected = reassemble(packets).unwrap();
            layout(packets, expected.len(), has_sni);
            let (prefix, actual_exts) = normalize(&actual);
            let (expected_prefix, expected_exts) = normalize(&expected);
            assert_eq!(prefix, expected_prefix, "ClientHello prefix");
            assert_eq!(
                actual_exts.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                expected_exts.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                "extension set"
            );
            for ((id, actual), (_, expected)) in actual_exts.iter().zip(&expected_exts) {
                assert_eq!(actual, expected, "extension {id:#x}");
            }
        }
        drop(connecting);
        endpoint.close(0u32.into(), b"offline fingerprint complete");
    }
}

#[tokio::test]
async fn firefox_quic_authenticates_roots_and_name_and_carries_data() {
    use std::sync::Arc;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        )),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    for (trusted, name, success) in [
        (true, "localhost", true),
        (true, "wrong.invalid", false),
        (false, "localhost", false),
    ] {
        let mut roots = rustls::RootCertStore::empty();
        let wrong = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        roots
            .add(if trusted {
                cert.cert.der().clone()
            } else {
                wrong.cert.der().clone()
            })
            .unwrap();
        let client = FirefoxLabClient::new(FIREFOX_160_LAB_ID, true, roots).unwrap();
        let endpoint = client
            .quic_endpoint("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let peer = tokio::spawn({
            let server = server.clone();
            async move {
                let result = server.accept().await.unwrap().await;
                if let Ok(conn) = result {
                    if !success {
                        conn.closed().await;
                        return;
                    }
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    assert_eq!(recv.read_to_end(64).await.unwrap(), b"firefox");
                    send.write_all(b"authenticated").await.unwrap();
                    send.finish().unwrap();
                    conn.closed().await;
                }
            }
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            endpoint.connect(address, name).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            result.is_ok(),
            success,
            "trusted={trusted}; name={name}; error={:?}",
            result.as_ref().err()
        );
        if let Ok(conn) = result {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"firefox").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(64).await.unwrap(), b"authenticated");
            conn.close(0u32.into(), b"test done");
        }
        endpoint.close(0u32.into(), b"test done");
        tokio::time::timeout(std::time::Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }
    server.close(0u32.into(), b"test done");
}

#[tokio::test]
async fn firefox_quic_refuses_overridden_stock_limits_before_io() {
    use std::sync::Arc;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = FirefoxLabClient::new(FIREFOX_160_LAB_ID, true, roots).unwrap();
    let (endpoint_config, mut config) = client.quic_configs().unwrap();
    assert_eq!(endpoint_config.get_max_udp_payload_size(), 65527);
    assert!(client.quic_endpoint("[::1]:0".parse().unwrap()).is_err());
    config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint =
        quinn::Endpoint::new(endpoint_config, None, socket, Arc::new(quinn::TokioRuntime)).unwrap();
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let error = endpoint
        .connect_with(config, sink.local_addr().unwrap(), "localhost")
        .err()
        .unwrap();
    assert!(error.to_string().contains("Firefox QUIC plan refused"));
    assert_eq!(
        sink.try_recv(&mut [0; 1252]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
