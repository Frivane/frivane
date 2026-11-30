//! Test support: a TCP ClientHello in canonical form, compared with the
//! literal Chrome 157 captures byte for byte and by position. Included by
//! path from the library tests (`chrome_outer_tls_tests.rs`) and from the
//! binary's `relay/secure/chrome_family_tests.rs`, which are separate test
//! crates.

const CHROME_157_IP: &str =
    include_str!("../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex");
const CHROME_157_SNI: &str =
    include_str!("../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex");

fn grease(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && hi & 0x0f == 0x0a
}

/// GREASE as the canonical form writes it, wherever Chrome put one.
const CANONICAL_GREASE: [u8; 2] = [0x0a, 0x0a];

/// Payload lengths of a GREASE ECH extension: `32 * random_size(4, 7)` plus
/// the 16-byte AES-GCM tag (`setup_ech_grease` in BoringSSL and AWS-LC 0.44).
/// The eight Chrome 157 captures hold 176 and 208.
const GREASE_ECH_PAYLOADS: [usize; 4] = [144, 176, 208, 240];

fn be16(bytes: &[u8], at: usize) -> usize {
    u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize
}

fn canonical_u16(pair: [u8; 2]) -> [u8; 2] {
    if grease(u16::from_be_bytes(pair)) {
        CANONICAL_GREASE
    } else {
        pair
    }
}

fn canonical_u16_list(list: &[u8]) -> Vec<u8> {
    assert_eq!(list.len() % 2, 0, "u16 list");
    list.chunks(2)
        .flat_map(|pair| canonical_u16([pair[0], pair[1]]))
        .collect()
}

/// One extension body with GREASE replaced in place and per-connection
/// secrets zeroed. Every other byte is kept.
fn canonical_extension_body(kind: u16, body: &[u8], ech_payload: &mut Option<usize>) -> Vec<u8> {
    match kind {
        // supported_groups, signature_algorithms: u16 length, u16 list.
        0x000a | 0x000d => {
            assert_eq!(2 + be16(body, 0), body.len(), "{kind:#06x} length");
            let mut out = body[..2].to_vec();
            out.extend(canonical_u16_list(&body[2..]));
            out
        }
        // supported_versions: u8 length, u16 list.
        0x002b => {
            assert_eq!(
                1 + body[0] as usize,
                body.len(),
                "supported_versions length"
            );
            let mut out = body[..1].to_vec();
            out.extend(canonical_u16_list(&body[1..]));
            out
        }
        // key_share: u16 length, then (group, u16 key length, key) entries.
        0x0033 => {
            assert_eq!(2 + be16(body, 0), body.len(), "key_share length");
            let mut out = body[..2].to_vec();
            let mut at = 2;
            while at < body.len() {
                let key = be16(body, at + 2);
                out.extend(canonical_u16([body[at], body[at + 1]]));
                out.extend_from_slice(&body[at + 2..at + 4]);
                out.resize(out.len() + key, 0);
                at += 4 + key;
            }
            assert_eq!(at, body.len(), "key_share entries");
            out
        }
        // Outer encrypted_client_hello: type, KDF, AEAD, config id, enc,
        // payload. Config id, enc and payload are random per hello.
        0xfe0d => {
            assert_eq!(body[0], 0, "outer ECH");
            let enc = be16(body, 6);
            let payload = be16(body, 8 + enc);
            assert_eq!(10 + enc + payload, body.len(), "ECH length");
            assert!(ech_payload.replace(payload).is_none(), "one ECH extension");
            let mut out = body[..5].to_vec();
            out.push(0);
            out.extend_from_slice(&body[6..8]);
            out.resize(out.len() + enc, 0);
            out
        }
        _ => body.to_vec(),
    }
}

/// A TCP ClientHello in canonical form, for an exact comparison with the
/// literal Chrome 157 capture.
///
/// Kept byte for byte and in place: record type and version, handshake type,
/// legacy version, session-id length, the cipher list in order, compression,
/// the leading and the trailing extension, and every byte of every extension
/// body, list order inside each body included.
///
/// Rewritten, because Chrome draws them per connection:
/// - every GREASE code point becomes `0a0a` where it stands: cipher,
///   extension type, group, key-share group, version, signature scheme;
/// - random, session id, key-share keys and the GREASE ECH config id and enc
///   are zeroed; the ECH payload is cut (its length is checked against
///   [`GREASE_ECH_PAYLOADS`]) and the enclosing lengths are recomputed;
/// - the extensions between the two GREASE ones are sorted by type, because
///   Chrome permutes them per connection. `middle` keeps the wire order for
///   the position tests.
pub(crate) struct CanonicalHello {
    pub(crate) fields: Vec<(String, String)>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) ech_payload: usize,
    pub(crate) middle: Vec<u16>,
    /// BoringSSL ties: the group and key-share GREASE are one value, and the
    /// two GREASE extensions differ.
    pub(crate) grease_links: (bool, bool),
}

pub(crate) fn canonical_hello(record: &[u8]) -> CanonicalHello {
    assert_eq!(
        &record[..3],
        &[0x16, 0x03, 0x01],
        "handshake record, TLS 1.0 record version"
    );
    assert_eq!(5 + be16(record, 3), record.len(), "exactly one record");
    let handshake = &record[5..];
    assert_eq!(handshake[0], 1, "ClientHello");
    let declared = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    assert_eq!(4 + declared, handshake.len(), "one handshake message");
    let hello = &handshake[4..];
    let mut fields = Vec::new();
    let mut body = Vec::new();
    let mut field = |name: &str, bytes: &[u8], body: &mut Vec<u8>| {
        fields.push((
            name.to_owned(),
            bytes.iter().map(|b| format!("{b:02x}")).collect(),
        ));
        body.extend_from_slice(bytes);
    };
    field("legacy_version", &hello[..2], &mut body);
    field("random", &[0; 32], &mut body);
    let mut at = 34;
    let session = hello[at] as usize;
    let mut session_id = vec![hello[at]];
    session_id.resize(1 + session, 0);
    field("session_id", &session_id, &mut body);
    at += 1 + session;
    let ciphers = be16(hello, at);
    let mut list = hello[at..at + 2].to_vec();
    list.extend(canonical_u16_list(&hello[at + 2..at + 2 + ciphers]));
    field("cipher_suites", &list, &mut body);
    at += 2 + ciphers;
    let compression = hello[at] as usize;
    field("compression", &hello[at..at + 1 + compression], &mut body);
    at += 1 + compression;
    let end = at + 2 + be16(hello, at);
    assert_eq!(end, hello.len(), "extensions end the ClientHello");
    at += 2;
    let mut extensions = Vec::new();
    while at < end {
        let kind = be16(hello, at) as u16;
        let length = be16(hello, at + 2);
        extensions.push((kind, &hello[at + 4..at + 4 + length]));
        at += 4 + length;
    }
    assert_eq!(at, end, "extension block");
    let (first, rest) = extensions.split_first().expect("extensions");
    let (last, middle) = rest.split_last().expect("two extensions");
    let mut sorted = middle.to_vec();
    sorted.sort_by_key(|(kind, _)| *kind);
    let mut ech_payload = None;
    let mut block = Vec::new();
    for (place, &(kind, data)) in std::iter::once(("first ", first))
        .chain(sorted.iter().map(|extension| ("", extension)))
        .chain(std::iter::once(("last ", last)))
    {
        let mut encoded = canonical_u16(kind.to_be_bytes()).to_vec();
        let data = canonical_extension_body(kind, data, &mut ech_payload);
        encoded.extend((data.len() as u16).to_be_bytes());
        encoded.extend_from_slice(&data);
        let [hi, lo] = canonical_u16(kind.to_be_bytes());
        fields.push((
            format!("extension {place}{hi:02x}{lo:02x}"),
            encoded.iter().map(|b| format!("{b:02x}")).collect(),
        ));
        block.extend(encoded);
    }
    body.extend((block.len() as u16).to_be_bytes());
    body.extend(block);
    let mut bytes = vec![0x16, 0x03, 0x01];
    bytes.extend(((4 + body.len()) as u16).to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    bytes.extend(body);

    let first_entry = |kind: u16, skip: usize| {
        let (_, data) = extensions
            .iter()
            .find(|(id, _)| *id == kind)
            .expect("extension");
        u16::from_be_bytes([data[skip], data[skip + 1]])
    };
    let group = first_entry(0x000a, 2);
    let share = first_entry(0x0033, 2);
    CanonicalHello {
        fields,
        bytes,
        ech_payload: ech_payload.expect("GREASE ECH"),
        middle: middle.iter().map(|(kind, _)| *kind).collect(),
        grease_links: (grease(group) && group == share, first.0 != last.0),
    }
}

/// Our ClientHello is Chrome 157's, byte for byte and by position, apart from
/// the per-connection values [`canonical_hello`] rewrites.
pub(crate) fn assert_canonical_chrome_157(record: &[u8], captures: &[Vec<u8>]) {
    let ours = canonical_hello(record);
    for capture in captures {
        let chrome = canonical_hello(capture);
        assert_eq!(ours.fields, chrome.fields, "canonical ClientHello fields");
        assert_eq!(ours.bytes, chrome.bytes, "canonical ClientHello bytes");
        assert_eq!(ours.grease_links, (true, true), "our GREASE ties");
        assert_eq!(chrome.grease_links, (true, true), "Chrome GREASE ties");
        assert!(
            GREASE_ECH_PAYLOADS.contains(&chrome.ech_payload),
            "Chrome ECH payload {}",
            chrome.ech_payload
        );
    }
    assert!(
        GREASE_ECH_PAYLOADS.contains(&ours.ech_payload),
        "our ECH payload {}",
        ours.ech_payload
    );
}

/// The Chrome 157 hello for the name the test dials: the SNI capture is
/// `relay.test`, the stand capture dialed an IP.
pub(crate) fn captures_for(name: &str) -> Vec<Vec<u8>> {
    let text = if name == "relay.test" {
        CHROME_157_SNI
    } else {
        CHROME_157_IP
    };
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let line = line.trim();
            (0..line.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
                .collect()
        })
        .collect()
}
