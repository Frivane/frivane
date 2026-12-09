//! Shared fixture helpers for the Safari family tests.
#![allow(dead_code)]

pub const SAFARI_SNI: &str = include_str!("../../fixtures/safari-26.3.1-tcp-clienthellos-sni.hex");
pub const SAFARI_IP: &str = include_str!("../../fixtures/safari-26.3.1-tcp-clienthellos-ip.hex");
pub const WEBKIT_TCP: &str =
    include_str!("../../fixtures/apple-wkwebview-26.3.1-tcp-clienthellos.hex");
pub const URLSESSION_TCP: &str =
    include_str!("../../fixtures/apple-urlsession-26.3.1-tcp-clienthellos.hex");
pub const WEBKIT_H2: &str = include_str!("../../fixtures/apple-wkwebview-26.3.1-h2-client.hex");
pub const URLSESSION_H2: &str =
    include_str!("../../fixtures/apple-urlsession-26.3.1-h2-client.hex");
pub const QUIC_HELLOS: &str =
    include_str!("../../fixtures/apple-urlsession-26.3.1-quic-clienthellos.hex");
pub const QUIC_DATAGRAMS: &str =
    include_str!("../../fixtures/apple-urlsession-26.3.1-quic-initial-datagrams.hex");

/// Records of a fixture file: one hex line each, `#` lines are comments.
pub fn records(text: &str) -> Vec<Vec<u8>> {
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| aegis_family_safari::codepoints::decode_hex(line.trim()).expect("fixture hex"))
        .collect()
}

pub fn is_grease(value: u16) -> bool {
    aegis_family_safari::codepoints::is_grease(value)
}

/// A parsed ClientHello: what the tests compare against the plans.
pub struct Hello {
    pub session_id_len: usize,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    pub fn ext(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, body)| body.as_slice())
    }

    /// Extension types in wire order; GREASE types written as `None`.
    pub fn order(&self) -> Vec<Option<u16>> {
        self.extensions
            .iter()
            .map(|(k, _)| (!is_grease(*k)).then_some(*k))
            .collect()
    }
}

fn be16(data: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([data[at], data[at + 1]]))
}

/// Parse one ClientHello handshake message (type, 24-bit length, body).
pub fn parse_message(msg: &[u8]) -> Hello {
    assert_eq!(msg[0], 1, "ClientHello type");
    let len = (usize::from(msg[1]) << 16) | be16(msg, 2);
    assert_eq!(msg.len(), 4 + len, "single message");
    let body = &msg[4..];
    let mut at = 2 + 32;
    let session_id_len = usize::from(body[at]);
    at += 1 + session_id_len;
    let cipher_len = be16(body, at);
    let ciphers = body[at + 2..at + 2 + cipher_len]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    at += 2 + cipher_len;
    at += 1 + usize::from(body[at]);
    let end = at + 2 + be16(body, at);
    assert_eq!(end, body.len(), "extensions end the hello");
    at += 2;
    let mut extensions = Vec::new();
    while at < end {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let ext_len = be16(body, at + 2);
        extensions.push((kind, body[at + 4..at + 4 + ext_len].to_vec()));
        at += 4 + ext_len;
    }
    Hello {
        session_id_len,
        ciphers,
        extensions,
    }
}

/// Parse a single TLS record that holds one ClientHello.
pub fn parse_record(record: &[u8]) -> Hello {
    assert_eq!(record[0], 22, "handshake record");
    assert_eq!(be16(record, 3) + 5, record.len(), "one record");
    parse_message(&record[5..])
}

/// Entries of a u16-length-prefixed list of u16 values.
pub fn u16_list(body: &[u8]) -> Vec<u16> {
    assert_eq!(be16(body, 0) + 2, body.len());
    body[2..]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

/// The checked-in profile, parsed by the shared schema-2 parser and passed
/// through the Safari rules.
pub fn profile() -> aegis_browser_profile::BrowserProfile {
    use aegis_browser_profile::FamilyRules;
    let parsed = aegis_browser_profile::parse_profile(aegis_family_safari::SAFARI_26_3_1_TOML)
        .expect("schema-2 profile parses");
    aegis_family_safari::SafariRules::validate(&parsed).expect("Safari rules accept it");
    parsed
}

/// Extension slots as wire tokens: GREASE is `None`.
pub fn slots(order: &[aegis_browser_profile::ExtSlot]) -> Vec<Option<u16>> {
    order
        .iter()
        .map(|slot| match slot {
            aegis_browser_profile::ExtSlot::Grease => None,
            aegis_browser_profile::ExtSlot::Id(id) => Some(*id),
        })
        .collect()
}
