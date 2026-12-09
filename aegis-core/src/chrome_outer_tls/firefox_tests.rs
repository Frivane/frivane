//! Compare a real driver's ClientHello with the recorded Firefox fingerprint.
use super::*;
use aegis_browser_profile::{FamilyRules, Transport};
use aegis_family_firefox::apply::AppliedTls;
use aegis_family_firefox::{FirefoxRules, FIREFOX_160_TOML};

fn fixture(text: &str) -> Vec<u8> {
    let line = text
        .lines()
        .find(|line| !line.starts_with('#') && !line.trim().is_empty())
        .unwrap();
    (0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
        .collect()
}
fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize
}

// Keep all deterministic bytes, including extension and key lengths. Mask only
// randoms, session ID, public keys, ECH entropy and the allowed AEAD bit.
fn normalize(mut record: Vec<u8>) -> Vec<u8> {
    record[11..43].fill(0);
    let sid = record[43] as usize;
    record[44..44 + sid].fill(0);
    let mut at = 44 + sid;
    at += 2 + u16_at(&record, at);
    at += 1 + record[at] as usize;
    at += 2;
    while at < record.len() {
        let kind = u16_at(&record, at);
        let len = u16_at(&record, at + 2);
        let body = &mut record[at + 4..at + 4 + len];
        if kind == 0x33 {
            let mut k = 2;
            let mut keys = Vec::new();
            while k < body.len() {
                let size = u16_at(body, k + 2);
                keys.push(body[k + 4..k + 4 + size].to_vec());
                body[k + 4..k + 4 + size].fill(0);
                k += 4 + size;
            }
            assert_eq!(keys.len(), 3);
            assert_eq!(&keys[0][keys[0].len() - 32..], &keys[1]);
        }
        if kind == 0xfe0d {
            assert!(matches!(u16_at(body, 3), 1 | 3));
            body[3..5].copy_from_slice(&1u16.to_be_bytes());
            body[5] = 0;
            let enc_len = u16_at(body, 6);
            body[8..8 + enc_len].fill(0);
            let payload_len = u16_at(body, 8 + enc_len);
            body[10 + enc_len..10 + enc_len + payload_len].fill(0);
        }
        at += 4 + len;
    }
    record
}

#[tokio::test]
async fn firefox_applied_clienthello_matches_capture() {
    use tokio::io::AsyncReadExt;
    let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML).unwrap();
    for (name, text) in [
        (
            "sni",
            include_str!(
                "../../../aegis-family-firefox/fixtures/firefox-160.0-tcp-clienthellos-sni.hex"
            ),
        ),
        (
            "127.0.0.1",
            include_str!(
                "../../../aegis-family-firefox/fixtures/firefox-160.0-tcp-clienthellos-ip.hex"
            ),
        ),
    ] {
        let expected = fixture(text);
        let name = if name == "sni" {
            captured_sni(&expected)
        } else {
            name.to_owned()
        };
        let cert = rcgen::generate_simple_self_signed(vec!["outer.invalid".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let plan = AppliedTls::new(FirefoxRules::tls_plan(&p, Transport::Tcp)).unwrap();
        let connector =
            FirefoxOuterConnector::new(roots, &[b"h2".to_vec(), b"http/1.1".to_vec()], plan)
                .unwrap();
        let (client, mut peer) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            connector
                .connect(ServerName::try_from(name).unwrap(), client)
                .await
        });
        let mut header = [0; 5];
        peer.read_exact(&mut header).await.unwrap();
        let mut wire = header.to_vec();
        wire.resize(5 + u16_at(&header, 3), 0);
        peer.read_exact(&mut wire[5..]).await.unwrap();
        task.abort();
        let _ = task.await;
        assert_eq!(normalize(wire), normalize(expected));
    }
}

fn captured_sni(record: &[u8]) -> String {
    let mut at = 44 + record[43] as usize;
    at += 2 + u16_at(record, at);
    at += 1 + record[at] as usize;
    at += 2;
    while at < record.len() {
        let kind = u16_at(record, at);
        let len = u16_at(record, at + 2);
        if kind == 0 {
            return String::from_utf8(record[at + 9..at + 4 + len].to_vec()).unwrap();
        }
        at += 4 + len;
    }
    panic!("SNI fixture lacks a name")
}

#[tokio::test]
async fn firefox_authenticates_tls13_and_reads_protected_records_without_rsl_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["outer.invalid".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let plan = AppliedTls::new(FirefoxRules::tls_plan(&p, Transport::Tcp)).unwrap();
    let connector = FirefoxOuterConnector::new(roots, &[b"h2".to_vec()], plan).unwrap();
    let (client, server) = tokio::io::duplex(8192);
    let (client, server) = tokio::join!(
        connector.connect(ServerName::try_from("outer.invalid").unwrap(), client),
        acceptor.accept(server)
    );
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));
    assert_eq!(client.handshake_kind(), rustls::HandshakeKind::Full);
    server
        .write_all(b"authenticated Firefox transport")
        .await
        .unwrap();
    server.flush().await.unwrap();
    let mut reply = vec![0; 31];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, b"authenticated Firefox transport");
}

mod rsl;
mod rsl_peer;
