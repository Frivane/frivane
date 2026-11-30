//! Additive, opaque-ID disclosure policy. Never log matched configured values.
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisclosurePolicy {
    markers: Vec<Marker>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    id: String,
    class: Class,
    literal: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Class {
    Credential,
    PrivateHost,
    PrivateIp,
    DeveloperPath,
    Symbol,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::PrivateHost => "private_host",
            Self::PrivateIp => "private_ip",
            Self::DeveloperPath => "developer_path",
            Self::Symbol => "symbol",
        }
    }
}

const BASELINE: &[(Class, &str)] = &[
    (Class::Credential, "password="),
    (Class::Credential, "password ="),
    (Class::Credential, "password:"),
    (Class::Credential, "\"password\""),
    (Class::Credential, "passwd="),
    (Class::Credential, "authorization: bearer "),
    (Class::Credential, "authorization: basic "),
    (Class::Credential, "-----begin private key-----"),
    (Class::Credential, "-----begin rsa private key-----"),
    (Class::Credential, "-----begin ec private key-----"),
    (Class::Credential, "-----begin openssh private key-----"),
    (Class::Credential, "aws_secret_access_key"),
    (Class::Credential, "client_secret"),
    (Class::Credential, "access_token"),
    (Class::Credential, "api_key"),
    (Class::Credential, "apikey="),
    (Class::Credential, "token="),
    (Class::Credential, "ghp_"),
    (Class::Credential, "github_pat_"),
    (Class::PrivateHost, ".internal"),
    (Class::PrivateHost, ".corp"),
    (Class::PrivateHost, ".local"),
    (Class::PrivateHost, ".lan"),
    (Class::DeveloperPath, "/users/"),
    (Class::DeveloperPath, "/home/"),
    (Class::DeveloperPath, "\\users\\"),
    (Class::DeveloperPath, "/private/var/folders/"),
];

impl DisclosurePolicy {
    pub(super) fn load(path: Option<&Path>) -> Result<Self, Box<dyn std::error::Error>> {
        let Some(path) = path else {
            return Ok(Self { markers: vec![] });
        };
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.len() > 256 * 1024 {
            return Err("opsec policy must be a bounded regular file".into());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(256 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 256 * 1024 {
            return Err("opsec policy size exceeded".into());
        }
        // serde errors may contain literal values: never propagate them.
        let mut policy: Self =
            serde_json::from_slice(&bytes).map_err(|_| "opsec invalid disclosure policy")?;
        let mut ids = BTreeSet::new();
        if policy.markers.len() > 128
            || policy.markers.iter().any(|m| {
                m.id.is_empty()
                    || m.id.len() > 64
                    || !m
                        .id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    || !ids.insert(m.id.clone())
                    || m.literal.is_empty()
                    || !m.literal.is_ascii()
                    || m.literal.len() > 1024
            })
        {
            return Err("opsec invalid disclosure marker bounds or IDs".into());
        }
        for marker in &mut policy.markers {
            marker.literal.make_ascii_lowercase();
        }
        Ok(policy)
    }

    pub(super) fn inspect(&self, bytes: &[u8], hits: &mut BTreeSet<String>) {
        // Presence only. Callers pass one scanner window; there is no shorter
        // cap on URL userinfo than that buffer. `ranges_in` uses these predicates.
        if !userinfo_spans(bytes).is_empty() {
            hits.insert("disclosure_credential".into());
        }
        for &(class, literal) in BASELINE {
            if bytes
                .windows(literal.len())
                .any(|w| w == literal.as_bytes())
            {
                hits.insert(format!("disclosure_{}", class.label()));
            }
        }
        for marker in &self.markers {
            if bytes
                .windows(marker.literal.len())
                .any(|w| w == marker.literal.as_bytes())
            {
                hits.insert(format!("configured_{}_{}", marker.class.label(), marker.id));
            }
        }
        for token in bytes.split(ipv4_separator) {
            if parse_v4(token).is_some_and(private_v4) {
                hits.insert("disclosure_private_ipv4".into());
            }
        }
        for token in bytes.split(ipv6_separator) {
            if parse_v6(token).is_some_and(private_v6) {
                hits.insert("disclosure_private_ipv6".into());
            }
        }
    }

    /// Exact ranges `inspect` would flag on this buffer. Offsets are into `bytes`.
    pub(super) fn ranges_in(&self, bytes: &[u8]) -> Vec<(String, usize, usize)> {
        let mut found = Vec::new();
        for (start, end) in userinfo_spans(bytes) {
            found.push(("disclosure_credential".to_owned(), start, end));
        }
        for &(class, literal) in BASELINE {
            push_literal(
                &mut found,
                bytes,
                disclosure_name(class),
                literal.as_bytes(),
            );
        }
        for marker in &self.markers {
            let name = format!("configured_{}_{}", marker.class.label(), marker.id);
            push_literal(&mut found, bytes, &name, marker.literal.as_bytes());
        }
        for (start, end) in tokens(bytes, ipv4_separator) {
            if parse_v4(&bytes[start..end]).is_some_and(private_v4) {
                found.push(("disclosure_private_ipv4".to_owned(), start, end));
            }
        }
        for (start, end) in tokens(bytes, ipv6_separator) {
            if parse_v6(&bytes[start..end]).is_some_and(private_v6) {
                found.push(("disclosure_private_ipv6".to_owned(), start, end));
            }
        }
        found
    }

    pub(super) fn each_literal(&self, mut visit: impl FnMut(&str, &[u8])) {
        for &(class, literal) in BASELINE {
            visit(disclosure_name(class), literal.as_bytes());
        }
        for marker in &self.markers {
            let name = format!("configured_{}_{}", marker.class.label(), marker.id);
            visit(&name, marker.literal.as_bytes());
        }
    }
}

pub(super) fn public_ipv4_ranges(bytes: &[u8]) -> Vec<(usize, usize)> {
    tokens(bytes, ipv4_separator)
        .into_iter()
        .filter(|&(start, end)| parse_v4(&bytes[start..end]).is_some_and(public_v4))
        .collect()
}

fn push_literal(out: &mut Vec<(String, usize, usize)>, hay: &[u8], class: &str, needle: &[u8]) {
    if needle.is_empty() || needle.len() > hay.len() {
        return;
    }
    let mut from = 0;
    while let Some(start) = find_literal(hay, needle, from) {
        let end = start + needle.len();
        out.push((class.to_owned(), start, end));
        from = end;
    }
}

fn find_literal(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|index| from + index)
}

fn tokens(bytes: &[u8], separator: fn(&u8) -> bool) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if separator(&bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && !separator(&bytes[index]) {
            index += 1;
        }
        found.push((start, index));
    }
    found
}

fn ipv4_separator(byte: &u8) -> bool {
    !byte.is_ascii_digit() && *byte != b'.'
}

fn ipv6_separator(byte: &u8) -> bool {
    !byte.is_ascii_hexdigit() && !matches!(*byte, b'.' | b':')
}

fn parse_v4(token: &[u8]) -> Option<std::net::Ipv4Addr> {
    std::str::from_utf8(token)
        .ok()
        .and_then(|text| text.parse().ok())
}

fn parse_v6(token: &[u8]) -> Option<std::net::Ipv6Addr> {
    std::str::from_utf8(token)
        .ok()
        .and_then(|text| text.parse().ok())
}

fn private_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_link_local()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
}

fn public_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (18..=19).contains(&b)))
}

fn private_v6(ip: std::net::Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || ip.to_ipv4_mapped().is_some_and(private_v4)
}

/// Scheme start and exclusive authority end for each URL whose authority
/// contains `@`. The authority runs to a delimiter or to the end of `bytes`.
pub(super) fn userinfo_spans(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    for scheme in [b"http://".as_slice(), b"https://".as_slice()] {
        if bytes.len() < scheme.len() {
            continue;
        }
        for (index, window) in bytes.windows(scheme.len()).enumerate() {
            if window != scheme {
                continue;
            }
            let auth_at = index + scheme.len();
            let authority = bytes[auth_at..]
                .split(|byte| {
                    matches!(byte, b'/' | b'?' | b'#' | b'"' | b'\'' | 0)
                        || byte.is_ascii_whitespace()
                })
                .next()
                .unwrap_or_default();
            if authority.contains(&b'@') {
                found.push((index, auth_at + authority.len()));
            }
        }
    }
    found
}

fn disclosure_name(class: Class) -> &'static str {
    match class {
        Class::Credential => "disclosure_credential",
        Class::PrivateHost => "disclosure_private_host",
        Class::PrivateIp => "disclosure_private_ip",
        Class::DeveloperPath => "disclosure_developer_path",
        Class::Symbol => "disclosure_symbol",
    }
}
