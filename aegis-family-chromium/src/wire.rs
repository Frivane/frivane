//! TCP ClientHello extension walk and the HTTP/2 connection preface.
//!
//! `connection_preface` repeats `aegis-browser-profile` until that crate is
//! in this tree. The bytes are checked against the measured preface fixture.
//! This is not a second recipe. QUIC Initial decryption stays in the offline
//! Python check.

pub fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("hex".into());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        out.push((hex_val(bytes[index])? << 4) | hex_val(bytes[index + 1])?);
        index += 2;
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("hex".into()),
    }
}

pub fn connection_preface(settings: &[(u16, u32)], window: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(settings.len() * 6);
    for (id, value) in settings {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    push_frame(&mut out, 4, &payload);
    push_frame(&mut out, 8, &window.to_be_bytes());
    out
}

fn push_frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("frame length");
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(kind);
    out.push(0);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(payload);
}

pub fn record_extensions(record: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, String> {
    if record.len() < 9 || record[0] != 0x16 {
        return Err("tls record".into());
    }
    let claimed = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != 5 + claimed {
        return Err("tls record length".into());
    }
    let handshake = &record[5..];
    if handshake.len() < 4 || handshake[0] != 1 {
        return Err("client hello".into());
    }
    let message_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    if handshake.len() != 4 + message_len {
        return Err("handshake length".into());
    }
    walk_extensions(&handshake[4..])
}

fn walk_extensions(body: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, String> {
    let mut at = skip_front(body)?;
    let ext_len = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    let end = at + 2 + ext_len;
    if body.len() < end {
        return Err("extension block".into());
    }
    at += 2;
    let mut found = Vec::new();
    while at + 4 <= end {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
        let start = at + 4;
        let stop = start + len;
        if stop > end {
            return Err("extension".into());
        }
        found.push((kind, body[start..stop].to_vec()));
        at = stop;
    }
    if at != end {
        Err("extension tail".into())
    } else {
        Ok(found)
    }
}

fn skip_front(body: &[u8]) -> Result<usize, String> {
    let mut at = 2 + 32;
    if body.len() < at + 1 {
        return Err("session id".into());
    }
    at += 1 + body[at] as usize;
    if body.len() < at + 2 {
        return Err("ciphers".into());
    }
    at += 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    if body.len() < at + 1 {
        return Err("compression".into());
    }
    at += 1 + body[at] as usize;
    if body.len() < at + 2 {
        Err("extensions".into())
    } else {
        Ok(at)
    }
}
