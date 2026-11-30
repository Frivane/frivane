//! Bounded full-body comparison: only specified Chrome random domains are masked.
use super::common::{need, Cursor, Result};
use std::collections::BTreeMap;

fn grease(n: usize) -> bool {
    n & 0x0f0f == 0x0a0a && n >> 8 == n & 255
}
fn list(raw: &[u8]) -> Result<Vec<u8>> {
    need(raw.len().is_multiple_of(2), "tls_u16_list")?;
    Ok(raw
        .chunks_exact(2)
        .flat_map(|b| {
            if grease(usize::from(u16::from_be_bytes([b[0], b[1]]))) {
                [10, 10]
            } else {
                [b[0], b[1]]
            }
        })
        .collect())
}

fn extension(kind: usize, raw: &[u8]) -> Result<Vec<u8>> {
    let mut c = Cursor::new(raw);
    let out = match kind {
        10 | 13 => {
            let data = c.vector(2)?;
            let mut out = (data.len() as u16).to_be_bytes().to_vec();
            out.extend(list(data)?);
            out
        }
        43 => {
            let data = c.vector(1)?;
            let mut out = vec![data.len() as u8];
            out.extend(list(data)?);
            out
        }
        51 => {
            let data = c.vector(2)?;
            let mut keys = Cursor::new(data);
            let mut out = Vec::new();
            while keys.at < data.len() {
                let group = keys.number(2)?;
                let key = keys.vector(2)?;
                need(key.len() <= 2048, "key_share_size")?;
                out.extend((if grease(group) { 0x0a0a } else { group } as u16).to_be_bytes());
                out.extend((key.len() as u16).to_be_bytes());
                out.resize(out.len() + key.len(), 0);
            }
            out
        }
        0xfe0d => {
            need(c.number(1)? == 0, "ech_outer")?;
            let suite = c.take(4)?.to_vec();
            c.take(1)?;
            let enc = c.vector(2)?;
            let payload = c.vector(2)?;
            need(
                enc.len() == 32 && [144, 176, 208, 240].contains(&payload.len()),
                "ech_domain",
            )?;
            suite
        }
        _ => {
            c.take(raw.len())?;
            raw.to_vec()
        }
    };
    c.end()?;
    Ok(out)
}

pub fn canonical(record: &[u8]) -> Result<Vec<u8>> {
    let mut r = Cursor::new(record);
    need(r.take(3)? == [22, 3, 1], "tls_record")?;
    let message = r.vector(2)?;
    r.end()?;
    let mut h = Cursor::new(message);
    need(h.number(1)? == 1, "client_hello")?;
    let body = h.vector(3)?;
    h.end()?;
    let mut c = Cursor::new(body);
    let mut out = c.take(2)?.to_vec();
    c.take(32)?;
    let session = c.vector(1)?;
    need(session.len() <= 32, "session_id")?;
    out.push(session.len() as u8);
    let ciphers = c.vector(2)?;
    out.extend((ciphers.len() as u16).to_be_bytes());
    out.extend(list(ciphers)?);
    let compression = c.vector(1)?;
    need(compression == [0], "compression")?;
    out.extend(compression);
    let raw = c.vector(2)?;
    c.end()?;
    let mut e = Cursor::new(raw);
    let mut items = BTreeMap::new();
    let mut kinds = Vec::new();
    let mut grease_count = 0;
    let mut grease_bodies = Vec::new();
    while e.at < raw.len() {
        need(kinds.len() < 64, "extension_count")?;
        let kind = e.number(2)?;
        let body = e.vector(2)?;
        kinds.push(kind);
        if grease(kind) {
            grease_count += 1;
            need(body.is_empty() || body == [0], "grease_body")?;
            grease_bodies.push(body.to_vec());
        } else {
            need(
                items.insert(kind, extension(kind, body)?).is_none(),
                "duplicate_extension",
            )?;
        }
    }
    need(
        kinds.len() <= 64
            && grease_count == 2
            && kinds.first().copied().is_some_and(grease)
            && kinds.last().copied().is_some_and(grease),
        "grease_extensions",
    )?;
    out.push(grease_count);
    for body in grease_bodies {
        out.push(body.len() as u8);
        out.extend(body);
    }
    for (kind, value) in items {
        out.extend((kind as u16).to_be_bytes());
        out.extend((value.len() as u16).to_be_bytes());
        out.extend(value);
    }
    Ok(out)
}

pub fn compare(reference: &[u8], observed: &[u8]) -> Result<()> {
    need(
        canonical(reference)? == canonical(observed)?,
        "full_tls_hello_diff",
    )
}
