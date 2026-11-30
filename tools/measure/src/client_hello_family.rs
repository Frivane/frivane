//! Chrome-family ClientHello identity.
//!
//! A raw ClientHello hash changes on every connection: random, session id,
//! key-share bytes, GREASE values, and, since Chrome 110, extension order.
//! Two connections from the same Chrome build must therefore compare equal
//! after JA4 (sorted non-GREASE extensions) and the stable fields below.
//! Key material, GREASE, and extension order are not identity.

use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    Tcp,
    Quic,
}

/// Fields that stay put across two connections of one Chrome build.
/// Cipher suites and extension types are sorted sets with GREASE removed.
/// Groups, signature algorithms, and key-share groups keep their non-GREASE
/// wire order. ECH keeps suite and encoding length, not the random payload.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientHelloFamily {
    pub ja4: String,
    pub legacy_version: u16,
    pub supported_versions: Vec<u16>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub alpn: Vec<String>,
    pub key_share_groups: Vec<u16>,
    pub ech_kind: String,
    pub ech_kdf: u16,
    pub ech_aead: u16,
    pub ech_enc_len: u16,
    pub compress_certificate: Vec<u16>,
    pub application_settings: Vec<String>,
    pub psk_modes: Vec<u8>,
    pub record_size_limit: u16,
    pub sni_present: bool,
}

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_COMPRESS_CERTIFICATE: u16 = 27;
const EXT_RECORD_SIZE_LIMIT: u16 = 28;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_PSK_MODES: u16 = 45;
const EXT_KEY_SHARE: u16 = 51;
const EXT_APPLICATION_SETTINGS: u16 = 17513;
const EXT_APPLICATION_SETTINGS_NEW: u16 = 17613;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 65037;

impl ClientHelloFamily {
    pub(crate) fn unobserved() -> Self {
        Self {
            ja4: "unobserved".into(),
            legacy_version: 0,
            supported_versions: Vec::new(),
            cipher_suites: Vec::new(),
            extensions: Vec::new(),
            supported_groups: Vec::new(),
            signature_algorithms: Vec::new(),
            alpn: Vec::new(),
            key_share_groups: Vec::new(),
            ech_kind: "absent".into(),
            ech_kdf: 0,
            ech_aead: 0,
            ech_enc_len: 0,
            compress_certificate: Vec::new(),
            application_settings: Vec::new(),
            psk_modes: Vec::new(),
            record_size_limit: 0,
            sni_present: false,
        }
    }

    pub(crate) fn bounded(&self) -> bool {
        ja4_token(&self.ja4)
            && matches!(self.ech_kind.as_str(), "absent" | "outer" | "inner")
            && list_ok(&self.supported_versions, 8)
            && list_ok(&self.cipher_suites, 64)
            && list_ok(&self.extensions, 64)
            && list_ok(&self.supported_groups, 32)
            && list_ok(&self.signature_algorithms, 32)
            && list_ok(&self.key_share_groups, 8)
            && list_ok(&self.compress_certificate, 8)
            && self.alpn.len() <= 8
            && self.alpn.iter().all(|name| protocol_name(name))
            && self.application_settings.len() <= 8
            && self
                .application_settings
                .iter()
                .all(|name| protocol_name(name))
            && self.psk_modes.len() <= 8
            && self.supported_versions.iter().all(|v| !grease16(*v))
            && self.cipher_suites.iter().all(|v| !grease16(*v))
            && self.extensions.iter().all(|v| !grease16(*v))
            && self.supported_groups.iter().all(|v| !grease16(*v))
            && self.signature_algorithms.iter().all(|v| !grease16(*v))
            && self.key_share_groups.iter().all(|v| !grease16(*v))
            && self.psk_modes.iter().all(|v| !grease8(*v))
    }

    /// Names of stable fields that differ. Empty means the two hellos are one
    /// Chrome family, even when the raw bytes differ.
    pub(crate) fn diff(&self, other: &Self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.ja4 != other.ja4 {
            names.push("ja4");
        }
        if self.legacy_version != other.legacy_version {
            names.push("legacy_version");
        }
        if self.supported_versions != other.supported_versions {
            names.push("supported_versions");
        }
        if self.cipher_suites != other.cipher_suites {
            names.push("cipher_suites");
        }
        if self.extensions != other.extensions {
            names.push("extensions");
        }
        if self.supported_groups != other.supported_groups {
            names.push("supported_groups");
        }
        if self.signature_algorithms != other.signature_algorithms {
            names.push("signature_algorithms");
        }
        if self.alpn != other.alpn {
            names.push("alpn");
        }
        if self.key_share_groups != other.key_share_groups {
            names.push("key_share_groups");
        }
        if self.ech_kind != other.ech_kind
            || self.ech_kdf != other.ech_kdf
            || self.ech_aead != other.ech_aead
            || self.ech_enc_len != other.ech_enc_len
        {
            names.push("ech");
        }
        if self.compress_certificate != other.compress_certificate {
            names.push("compress_certificate");
        }
        if self.application_settings != other.application_settings {
            names.push("application_settings");
        }
        if self.psk_modes != other.psk_modes {
            names.push("psk_modes");
        }
        if self.record_size_limit != other.record_size_limit {
            names.push("record_size_limit");
        }
        if self.sni_present != other.sni_present {
            names.push("sni");
        }
        names
    }

    /// `buf` is a handshake ClientHello, or a TLS record that contains one.
    pub(crate) fn from_handshake(buf: &[u8], transport: Transport) -> Option<Self> {
        let message = handshake_message(buf)?;
        let raw = parse_message(message)?;
        let family = raw.family(transport)?;
        family.bounded().then_some(family)
    }
}

/// Return one exact extension body from a bounded ClientHello handshake.
/// A duplicate is ambiguous evidence and must not be selected by position.
pub(crate) fn unique_extension_body(buf: &[u8], kind: u16) -> Option<Vec<u8>> {
    let raw = parse_message(handshake_message(buf)?)?;
    let mut found = None;
    for (candidate, body) in raw.extensions {
        if candidate == kind && found.replace(body).is_some() {
            return None;
        }
    }
    found
}

fn list_ok(values: &[u16], max: usize) -> bool {
    values.len() <= max
}

fn protocol_name(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b' ')
}

fn ja4_token(value: &str) -> bool {
    value == "unobserved"
        || ((10..=80).contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
}

fn grease16(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && hi & 0x0f == 0x0a
}

fn grease8(value: u8) -> bool {
    value & 0x0f == 0x0a
}

fn handshake_message(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() >= 9 && buf[0] == 22 && buf[5] == 1 {
        let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if buf.len() < 5 + len {
            return None;
        }
        return Some(&buf[5..5 + len]);
    }
    Some(buf)
}

struct RawHello {
    legacy_version: u16,
    cipher_suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl RawHello {
    fn family(self, transport: Transport) -> Option<ClientHelloFamily> {
        let mut ciphers: Vec<u16> = self
            .cipher_suites
            .into_iter()
            .filter(|value| !grease16(*value))
            .collect();
        ciphers.sort_unstable();
        let mut extensions: Vec<u16> = self
            .extensions
            .iter()
            .map(|(kind, _)| *kind)
            .filter(|kind| !grease16(*kind))
            .collect();
        extensions.sort_unstable();
        extensions.dedup();

        let body = |kind: u16| -> Option<&[u8]> {
            self.extensions
                .iter()
                .find(|(candidate, _)| *candidate == kind)
                .map(|(_, bytes)| bytes.as_slice())
        };
        let versions = match body(EXT_SUPPORTED_VERSIONS) {
            Some(bytes) => u16_list_u8(bytes)?
                .into_iter()
                .filter(|v| !grease16(*v))
                .collect(),
            None => Vec::new(),
        };
        let groups = match body(EXT_SUPPORTED_GROUPS) {
            Some(bytes) => u16_list_u16(bytes)?
                .into_iter()
                .filter(|v| !grease16(*v))
                .collect(),
            None => Vec::new(),
        };
        let signatures = match body(EXT_SIGNATURE_ALGORITHMS) {
            Some(bytes) => u16_list_u16(bytes)?
                .into_iter()
                .filter(|v| !grease16(*v))
                .collect(),
            None => Vec::new(),
        };
        let alpn = match body(EXT_ALPN) {
            Some(bytes) => protocol_list(bytes)?,
            None => Vec::new(),
        };
        let key_share_groups = match body(EXT_KEY_SHARE) {
            Some(bytes) => key_share_groups(bytes)?,
            None => Vec::new(),
        };
        let (ech_kind, ech_kdf, ech_aead, ech_enc_len) = match body(EXT_ENCRYPTED_CLIENT_HELLO) {
            Some(bytes) => ech(bytes)?,
            None => ("absent".into(), 0, 0, 0),
        };
        let compress_certificate = match body(EXT_COMPRESS_CERTIFICATE) {
            Some(bytes) => u16_list_u8(bytes)?,
            None => Vec::new(),
        };
        let mut application_settings = Vec::new();
        for kind in [EXT_APPLICATION_SETTINGS, EXT_APPLICATION_SETTINGS_NEW] {
            if let Some(bytes) = body(kind) {
                application_settings.extend(protocol_list(bytes)?);
            }
        }
        let psk_modes = match body(EXT_PSK_MODES) {
            Some(bytes) => psk_modes(bytes)?,
            None => Vec::new(),
        };
        let record_size_limit = match body(EXT_RECORD_SIZE_LIMIT) {
            Some(bytes) => record_size(bytes)?,
            None => 0,
        };
        let sni_present = match body(EXT_SERVER_NAME) {
            Some(bytes) => sni_present(bytes)?,
            None => false,
        };
        let max_version = versions
            .iter()
            .copied()
            .max()
            .unwrap_or(self.legacy_version);
        let ja4 = ja4(
            transport,
            max_version,
            sni_present,
            &ciphers,
            &extensions,
            &signatures,
            alpn.first().map(String::as_str),
        );
        Some(ClientHelloFamily {
            ja4,
            legacy_version: self.legacy_version,
            supported_versions: versions,
            cipher_suites: ciphers,
            extensions,
            supported_groups: groups,
            signature_algorithms: signatures,
            alpn,
            key_share_groups,
            ech_kind,
            ech_kdf,
            ech_aead,
            ech_enc_len,
            compress_certificate,
            application_settings,
            psk_modes,
            record_size_limit,
            sni_present,
        })
    }
}

fn parse_message(message: &[u8]) -> Option<RawHello> {
    if message.len() < 4 || message[0] != 1 || message.len() > 16_384 {
        return None;
    }
    let len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if message.len() < 4 + len {
        return None;
    }
    let body = &message[4..4 + len];
    if body.len() < 35 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut offset = 34;
    let session = body[offset] as usize;
    offset = offset.checked_add(1 + session)?;
    if offset + 2 > body.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2;
    if cipher_len == 0 || !cipher_len.is_multiple_of(2) || offset + cipher_len > body.len() {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(cipher_len / 2);
    for pair in body[offset..offset + cipher_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    offset += cipher_len;
    if offset >= body.len() {
        return None;
    }
    let compression = body[offset] as usize;
    offset = offset.checked_add(1 + compression)?;
    if offset > body.len() {
        return None;
    }
    let mut extensions = Vec::new();
    if offset != body.len() {
        if offset + 2 > body.len() {
            return None;
        }
        let ext_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2;
        if offset + ext_len != body.len() {
            return None;
        }
        let end = offset + ext_len;
        while offset + 4 <= end {
            let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            offset += 4;
            if offset + len > end {
                return None;
            }
            extensions.push((kind, body[offset..offset + len].to_vec()));
            offset += len;
        }
        if offset != end {
            return None;
        }
    }
    Some(RawHello {
        legacy_version,
        cipher_suites,
        extensions,
    })
}

fn u16_list_u8(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.is_empty() {
        return None;
    }
    let len = bytes[0] as usize;
    if bytes.len() != 1 + len || !len.is_multiple_of(2) {
        return None;
    }
    Some(pairs(&bytes[1..]))
}

fn u16_list_u16(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len || !len.is_multiple_of(2) {
        return None;
    }
    Some(pairs(&bytes[2..]))
}

fn pairs(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

fn protocol_list(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len || len == 0 {
        return None;
    }
    let mut offset = 2;
    let end = 2 + len;
    let mut names = Vec::new();
    while offset < end {
        let name_len = bytes[offset] as usize;
        offset += 1;
        if name_len == 0 || offset + name_len > end {
            return None;
        }
        let name = std::str::from_utf8(&bytes[offset..offset + name_len]).ok()?;
        if !protocol_name(name) {
            return None;
        }
        names.push(name.to_string());
        offset += name_len;
    }
    Some(names)
}

fn key_share_groups(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len {
        return None;
    }
    let mut offset = 2;
    let end = 2 + len;
    let mut groups = Vec::new();
    while offset < end {
        if offset + 4 > end {
            return None;
        }
        let group = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let key_len = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;
        if key_len == 0 || offset + key_len > end {
            return None;
        }
        offset += key_len;
        if !grease16(group) {
            groups.push(group);
        }
    }
    Some(groups)
}

fn ech(bytes: &[u8]) -> Option<(String, u16, u16, u16)> {
    match bytes.first().copied()? {
        1 if bytes.len() == 1 => Some(("inner".into(), 0, 0, 0)),
        0 => {
            if bytes.len() < 8 {
                return None;
            }
            let kdf = u16::from_be_bytes([bytes[1], bytes[2]]);
            let aead = u16::from_be_bytes([bytes[3], bytes[4]]);
            let enc_len = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
            let payload_at = 8 + enc_len;
            if bytes.len() < payload_at + 2 {
                return None;
            }
            let payload_len =
                u16::from_be_bytes([bytes[payload_at], bytes[payload_at + 1]]) as usize;
            if payload_len == 0 || bytes.len() != payload_at + 2 + payload_len {
                return None;
            }
            Some(("outer".into(), kdf, aead, enc_len as u16))
        }
        _ => None,
    }
}

fn psk_modes(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        return None;
    }
    let len = bytes[0] as usize;
    if bytes.len() != 1 + len || len == 0 {
        return None;
    }
    Some(
        bytes[1..]
            .iter()
            .copied()
            .filter(|mode| !grease8(*mode))
            .collect(),
    )
}

fn record_size(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 2 {
        return None;
    }
    let value = u16::from_be_bytes([bytes[0], bytes[1]]);
    (value >= 64).then_some(value)
}

fn sni_present(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len {
        return None;
    }
    let mut offset = 2;
    let end = 2 + len;
    let mut present = false;
    while offset < end {
        if offset + 3 > end {
            return None;
        }
        let kind = bytes[offset];
        let name_len = u16::from_be_bytes([bytes[offset + 1], bytes[offset + 2]]) as usize;
        offset += 3;
        if offset + name_len > end {
            return None;
        }
        if kind == 0 && name_len > 0 {
            present = true;
        }
        offset += name_len;
    }
    Some(present)
}

fn ja4(
    transport: Transport,
    version: u16,
    sni: bool,
    ciphers: &[u16],
    extensions: &[u16],
    signatures: &[u16],
    alpn: Option<&str>,
) -> String {
    let letter = match transport {
        Transport::Tcp => 't',
        Transport::Quic => 'q',
    };
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let alpn = match alpn.filter(|name| !name.is_empty()) {
        Some(name) => {
            let bytes = name.as_bytes();
            format!("{}{}", bytes[0] as char, bytes[bytes.len() - 1] as char)
        }
        None => "00".into(),
    };
    let a = format!(
        "{letter}{version}{}{:02}{:02}{alpn}",
        if sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        extensions.len().min(99),
    );
    let mut hashed = extensions
        .iter()
        .copied()
        .filter(|kind| *kind != EXT_SERVER_NAME && *kind != EXT_ALPN)
        .collect::<Vec<_>>();
    hashed.sort_unstable();
    let signatures = hex_list(signatures);
    let extension_input = if signatures.is_empty() {
        hex_list(&hashed)
    } else {
        format!("{}_{signatures}", hex_list(&hashed))
    };
    format!(
        "{a}_{}_{}",
        truncated_sha256(&hex_list(ciphers)),
        truncated_sha256(&extension_input)
    )
}

fn hex_list(values: &[u16]) -> String {
    values
        .iter()
        .map(|value| format!("{value:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn truncated_sha256(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".into();
    }
    Sha256::digest(input.as_bytes())
        .iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
pub(crate) fn two_chrome_handshakes() -> (Vec<u8>, Vec<u8>) {
    (sample_handshake(false), sample_handshake(true))
}

#[cfg(test)]
pub(crate) fn chrome_handshake_without_aes_128() -> Vec<u8> {
    sample_handshake_parts(true, false)
}

#[cfg(test)]
fn sample_handshake(unstable: bool) -> Vec<u8> {
    sample_handshake_parts(unstable, true)
}

#[cfg(test)]
fn sample_handshake_parts(unstable: bool, aes_128: bool) -> Vec<u8> {
    let grease = if unstable { 0x4a4au16 } else { 0x1a1a };
    let other = if unstable { 0xbabau16 } else { 0x2a2a };
    let mut ciphers = vec![grease];
    if aes_128 {
        ciphers.push(0x1301);
    }
    ciphers.extend([0x1302, 0x1303]);
    let sni = ext(0, &sni_body("site.test"));
    let groups = ext(10, &u16_len_body(&[grease, 0x11ec, 0x001d, 0x0017]));
    let signatures = ext(13, &u16_len_body(&[other, 0x0403, 0x0804, 0x0401]));
    let alpn = ext(16, &protocol_body(&["h2"]));
    let versions = ext(43, &u8_len_body(&[grease, 0x0304]));
    let key = vec![if unstable { 0x22 } else { 0x11 }; 32];
    let grease_key = [0xab];
    let shares = ext(
        51,
        &key_share_body(&[(grease, &grease_key), (0x001d, key.as_slice())]),
    );
    let psk = ext(45, &[0x02, grease as u8, 0x01]);
    let record = ext(28, &0x4001u16.to_be_bytes());
    let compress = ext(27, &u8_len_body(&[0x0002]));
    let alps = ext(17613, &protocol_body(&["h2"]));
    let enc = vec![if unstable { 9 } else { 3 }; 32];
    let payload = vec![if unstable { 5 } else { 7 }; 24];
    let ech = ext(
        65037,
        &ech_body(0x0001, 0x0001, if unstable { 2 } else { 9 }, &enc, &payload),
    );
    let grease_ext = ext(other, &[0x00]);
    let ems = ext(23, &[]);
    let mut parts = vec![
        sni, groups, signatures, alpn, versions, shares, psk, record, compress, alps, ech,
        grease_ext, ems,
    ];
    if unstable {
        parts.reverse();
    }
    let extensions = parts.concat();
    let mut body = Vec::new();
    body.extend(0x0303u16.to_be_bytes());
    body.extend(std::iter::repeat_n(if unstable { 0x5a } else { 0xa5 }, 32));
    let session = if unstable {
        vec![0x01, 0x02, 0x03]
    } else {
        Vec::new()
    };
    body.push(session.len() as u8);
    body.extend(&session);
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    for cipher in ciphers {
        body.extend(cipher.to_be_bytes());
    }
    body.extend([0x01, 0x00]);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut message = vec![1];
    message.extend((body.len() as u32).to_be_bytes()[1..].iter().copied());
    message.extend(body);
    message
}

#[cfg(test)]
fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(kind.to_be_bytes());
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

#[cfg(test)]
fn sni_body(host: &str) -> Vec<u8> {
    let mut name = vec![0];
    name.extend((host.len() as u16).to_be_bytes());
    name.extend(host.as_bytes());
    let mut body = (name.len() as u16).to_be_bytes().to_vec();
    body.extend(name);
    body
}

#[cfg(test)]
fn u16_len_body(values: &[u16]) -> Vec<u8> {
    let mut body = ((values.len() * 2) as u16).to_be_bytes().to_vec();
    for value in values {
        body.extend(value.to_be_bytes());
    }
    body
}

#[cfg(test)]
fn u8_len_body(values: &[u16]) -> Vec<u8> {
    let mut body = vec![(values.len() * 2) as u8];
    for value in values {
        body.extend(value.to_be_bytes());
    }
    body
}

#[cfg(test)]
fn protocol_body(names: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for name in names {
        list.push(name.len() as u8);
        list.extend(name.as_bytes());
    }
    let mut body = (list.len() as u16).to_be_bytes().to_vec();
    body.extend(list);
    body
}

#[cfg(test)]
fn key_share_body(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (group, key) in entries {
        list.extend(group.to_be_bytes());
        list.extend((key.len() as u16).to_be_bytes());
        list.extend(*key);
    }
    let mut body = (list.len() as u16).to_be_bytes().to_vec();
    body.extend(list);
    body
}

#[cfg(test)]
fn ech_body(kdf: u16, aead: u16, config: u8, enc: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut body = vec![0];
    body.extend(kdf.to_be_bytes());
    body.extend(aead.to_be_bytes());
    body.push(config);
    body.extend((enc.len() as u16).to_be_bytes());
    body.extend(enc);
    body.extend((payload.len() as u16).to_be_bytes());
    body.extend(payload);
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_chrome_connections_match_when_only_unstable_fields_change() {
        let (first, second) = two_chrome_handshakes();
        assert_ne!(first, second);
        let left = ClientHelloFamily::from_handshake(&first, Transport::Tcp).unwrap();
        let right = ClientHelloFamily::from_handshake(&second, Transport::Tcp).unwrap();
        assert_eq!(left, right);
        assert!(left.diff(&right).is_empty());
        assert!(left.ja4.starts_with("t13d"));
        assert_eq!(left.cipher_suites, vec![0x1301, 0x1302, 0x1303]);
        assert_eq!(left.alpn, vec!["h2".to_string()]);
        assert_eq!(left.key_share_groups, vec![0x001d]);
        assert_eq!(left.ech_kind, "outer");
        assert_eq!(left.ech_enc_len, 32);
        assert_eq!(left.record_size_limit, 0x4001);
        assert_eq!(left.application_settings, vec!["h2".to_string()]);
        assert!(left.sni_present);
        assert!(left.extensions.is_sorted());
        let quic = ClientHelloFamily::from_handshake(&first, Transport::Quic).unwrap();
        assert_ne!(left.ja4, quic.ja4);
        assert!(left.diff(&quic).contains(&"ja4"));
    }

    #[test]
    fn a_missing_cipher_is_named_and_does_not_match() {
        let (first, _) = two_chrome_handshakes();
        let changed = chrome_handshake_without_aes_128();
        let left = ClientHelloFamily::from_handshake(&first, Transport::Tcp).unwrap();
        let right = ClientHelloFamily::from_handshake(&changed, Transport::Tcp).unwrap();
        let diff = left.diff(&right);
        assert!(diff.contains(&"cipher_suites"));
        assert!(diff.contains(&"ja4"));
        assert!(!diff.contains(&"alpn"));
        assert!(!diff.contains(&"ech"));
    }

    #[cfg(unix)]
    #[test]
    fn private_chrome_client_hello_parses_to_one_family_when_supplied() {
        // A captured browser record is private evidence. Public builds use
        // the synthetic family tests above and claim no browser capture.
        let path = std::env::var("AEGIS_PRIVATE_CHROME151_CLIENTHELLO").ok();
        let expected = std::env::var("AEGIS_PRIVATE_CHROME151_SHA256").ok();
        let (Some(path), Some(expected)) = (path.clone(), expected.clone()) else {
            assert!(
                path.is_none() && expected.is_none(),
                "incomplete private capture custody"
            );
            eprintln!("SKIP: private Chrome capture not supplied");
            return;
        };
        // Both crates include this test module by path. The same bounded,
        // held-descriptor reader serves the shell parity contract and this
        // Rust assertion; a metadata check followed by a pathname read would
        // follow a swapped link before the digest could reject its bytes.
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let repository = match manifest.file_name().and_then(|name| name.to_str()) {
            Some("aegis-client") => manifest.parent().unwrap(),
            Some("measure") => manifest.parent().unwrap().parent().unwrap(),
            _ => panic!("private capture test repository layout changed"),
        };
        let reader = repository.join("scripts/lib/private_chrome_capture_custody.py");
        let temporary = tempfile::tempdir().expect("private capture scratch unavailable");
        let copy = temporary
            .path()
            .canonicalize()
            .expect("private capture scratch path unavailable")
            .join("capture.raw");
        let status = std::process::Command::new("python3")
            .arg(reader)
            .arg(&path)
            .arg(&expected)
            .arg(&copy)
            .status()
            .expect("private capture reader unavailable");
        assert!(status.success(), "private capture custody refused");
        let bytes = {
            use std::io::Read;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let mut copied = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&copy)
                .expect("private capture copy unavailable");
            let before = copied.metadata().expect("private capture copy metadata");
            assert!(
                before.is_file()
                    && before.uid() == unsafe { libc::geteuid() }
                    && before.mode() & 0o077 == 0
                    && before.nlink() == 1
                    && (1..=65536).contains(&before.len())
            );
            let mut bytes = Vec::with_capacity(before.len() as usize);
            (&mut copied)
                .take(65537)
                .read_to_end(&mut bytes)
                .expect("private capture copy read refused");
            let after = copied.metadata().expect("private capture copy changed");
            let named = std::fs::symlink_metadata(&copy).expect("private capture copy name lost");
            assert!(
                bytes.len() as u64 == before.len()
                    && (
                        before.dev(),
                        before.ino(),
                        before.len(),
                        before.mtime_nsec()
                    ) == (after.dev(), after.ino(), after.len(), after.mtime_nsec())
                    && (before.dev(), before.ino()) == (named.dev(), named.ino())
                    && named.is_file()
            );
            bytes
        };
        assert!(
            hex::encode(Sha256::digest(&bytes)) == expected,
            "private capture digest mismatch"
        );
        let family = ClientHelloFamily::from_handshake(&bytes, Transport::Tcp).unwrap();
        assert!(family.ja4.starts_with("t13d1516h2_"));
        assert_eq!(family.legacy_version, 0x0303);
        assert_eq!(family.supported_versions, vec![0x0304, 0x0303]);
        assert!(family.cipher_suites.contains(&0x1301));
        assert!(!family.cipher_suites.iter().any(|v| grease16(*v)));
        assert_eq!(
            family.supported_groups,
            vec![0x11ec, 0x001d, 0x0017, 0x0018]
        );
        assert_eq!(family.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
        assert_eq!(family.key_share_groups, vec![0x11ec, 0x001d]);
        assert_eq!(family.ech_kind, "outer");
        assert_eq!(family.ech_kdf, 1);
        assert_eq!(family.ech_aead, 1);
        assert_eq!(family.ech_enc_len, 32);
        assert_eq!(family.compress_certificate, vec![2]);
        assert_eq!(family.application_settings, vec!["h2".to_string()]);
        assert_eq!(family.psk_modes, vec![1]);
        assert_eq!(family.record_size_limit, 0);
        assert!(family.sni_present);
        assert!(family.bounded());
    }
}
