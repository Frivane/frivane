//! User-carried ASCII armor around the unchanged owner-signed server list.
//! No device credentials, new trust keys, clock, storage or network I/O.
use super::{Checkpoint, Document, Fleet, Server, Trust, MAX_DOCUMENT_BYTES};
use sha2::{Digest, Sha256};

pub const MAX_ENVELOPE_BYTES: usize = MAX_DOCUMENT_BYTES * 2 + 8192;
const BEGIN: &str = "-----BEGIN DATA PACKAGE-----";
const END: &str = "-----END DATA PACKAGE-----";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("fleet envelope format, version or size rejected")]
    Format,
    #[error("fleet envelope checksum mismatch; copy the complete envelope again")]
    Checksum,
    #[error("fleet envelope expiry differs from the signed list")]
    Expiry,
    #[error(transparent)]
    Fleet(#[from] super::Error),
}

/// A verified candidate, not an already committed update. Persist document and
/// checkpoint in one transaction before using selected or starting a new cycle.
/// The old manifest need not still be current; its checkpoint must be retained.
#[derive(Debug)]
pub struct Prepared {
    document: Vec<u8>,
    fleet: Fleet,
    selected: Server,
}

impl Prepared {
    pub fn document(&self) -> &[u8] {
        &self.document
    }

    pub fn fleet(&self) -> &Fleet {
        &self.fleet
    }

    /// First owner-preferred server. Exhausted old preferences are discarded.
    pub fn selected(&self) -> &Server {
        &self.selected
    }
}

/// Export only a canonical, currently valid list verified by the owner's key.
/// The expiry header is a copy of the signed expiry, not a new lifetime.
pub fn issue(document: &[u8], trust: &Trust, now: u64) -> Result<String, Error> {
    trust.verify(document, now, None)?;
    let signed = Document::parse(document)?;
    let mut text = format!(
        "{BEGIN}\nVersion: {}\nExpires: {}\nSHA256: {}\n\n",
        signed.version(),
        signed.manifest().expires_at_unix_secs,
        hex::encode(Sha256::digest(document))
    );
    for chunk in document.chunks(32) {
        text.push_str(&hex::encode(chunk));
        text.push('\n');
    }
    text.push_str(END);
    text.push('\n');
    Ok(text)
}

/// Parse, checksum, signature, trust, time and monotonic generation admission.
/// Errors leave the caller's state untouched. Trust/checkpoint are local inputs.
/// LF and CRLF, with or without the final newline, are accepted; quoted mail,
/// prose, multiple envelopes, internal whitespace and unknown headers are not.
pub fn prepare(
    text: &[u8],
    trust: &Trust,
    now: u64,
    previous: Option<&Checkpoint>,
) -> Result<Prepared, Error> {
    let (document, expires, version) = decode(text)?;
    let fleet = trust.verify(&document, now, previous)?;
    let signed = Document::parse(&document)?;
    if signed.version() != version {
        return Err(Error::Format);
    }
    if signed.manifest().expires_at_unix_secs != expires {
        return Err(Error::Expiry);
    }
    let selected = fleet
        .connection_attempts(now, None)?
        .current(now)?
        .ok_or(Error::Format)?
        .clone();
    Ok(Prepared {
        document,
        fleet,
        selected,
    })
}

fn decode(text: &[u8]) -> Result<(Vec<u8>, u64, u8), Error> {
    if text.len() > MAX_ENVELOPE_BYTES || !text.is_ascii() {
        return Err(Error::Format);
    }
    let text = std::str::from_utf8(text).map_err(|_| Error::Format)?;
    let mut lines = text.lines();
    if lines.next() != Some(BEGIN) {
        return Err(Error::Format);
    }
    let version = match lines.next() {
        Some("Version: 1") => 1,
        Some("Version: 2") => 2,
        _ => return Err(Error::Format),
    };
    let expires_text = lines
        .next()
        .and_then(|line| line.strip_prefix("Expires: "))
        .ok_or(Error::Format)?;
    let expires: u64 = expires_text.parse().map_err(|_| Error::Format)?;
    if expires == 0 || expires.to_string() != expires_text {
        return Err(Error::Format);
    }
    let checksum = lines
        .next()
        .and_then(|line| line.strip_prefix("SHA256: "))
        .filter(|sum| sum.len() == 64 && lowercase_hex(sum))
        .ok_or(Error::Format)?;
    if lines.next() != Some("") {
        return Err(Error::Format);
    }
    let mut document = Vec::new();
    let mut short_line = false;
    loop {
        let line = lines.next().ok_or(Error::Format)?;
        if line == END {
            break;
        }
        if short_line || line.is_empty() || line.len() > 64 || !lowercase_hex(line) {
            return Err(Error::Format);
        }
        short_line = line.len() < 64;
        let chunk = hex::decode(line).map_err(|_| Error::Format)?;
        if document.len() + chunk.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::Format);
        }
        document.extend_from_slice(&chunk);
    }
    if document.is_empty() || lines.next().is_some() {
        return Err(Error::Format);
    }
    if hex::encode(Sha256::digest(&document)) != checksum {
        return Err(Error::Checksum);
    }
    Ok((document, expires, version))
}

fn lowercase_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
