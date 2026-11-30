//! Static-only, bounded QPACK field decoding for an authenticated H3 witness.

use crate::Error;
use std::collections::HashMap;
use std::sync::OnceLock;

use super::qpack_huffman_codes::HUFFMAN_CODES;

const MAX_FIELD_BLOCK: usize = 64 * 1024;
const MAX_STRING: usize = 16 * 1024;
const MAX_FIELDS: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub struct PseudoHeaders {
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
}

fn prefixed_int(input: &[u8], cursor: &mut usize, bits: u8) -> Result<(u8, u64), Error> {
    let first = *input
        .get(*cursor)
        .ok_or(Error::Crypto("QPACK integer truncated"))?;
    *cursor += 1;
    let mask = ((1u16 << bits) - 1) as u8;
    let mut value = u64::from(first & mask);
    if value < u64::from(mask) {
        return Ok((first, value));
    }
    let mut shift = 0u32;
    loop {
        let next = *input
            .get(*cursor)
            .ok_or(Error::Crypto("QPACK integer continuation truncated"))?;
        *cursor += 1;
        if shift > 56 {
            return Err(Error::Crypto("QPACK integer oversized"));
        }
        let part = u64::from(next & 0x7f)
            .checked_shl(shift)
            .ok_or(Error::Crypto("QPACK integer oversized"))?;
        value = value
            .checked_add(part)
            .filter(|value| *value < (1u64 << 62))
            .ok_or(Error::Crypto("QPACK integer oversized"))?;
        if next & 0x80 == 0 {
            return Ok((first, value));
        }
        shift += 7;
    }
}

fn decode_huffman(encoded: &[u8]) -> Result<Vec<u8>, Error> {
    static CODES: OnceLock<HashMap<(u8, u32), u16>> = OnceLock::new();
    let codes = CODES.get_or_init(|| {
        HUFFMAN_CODES
            .iter()
            .enumerate()
            .map(|(symbol, &(width, code))| ((width as u8, code as u32), symbol as u16))
            .collect()
    });
    let mut decoded = Vec::new();
    let mut word = 0u32;
    let mut width = 0u8;
    for byte in encoded {
        for bit in (0..8).rev() {
            word = (word << 1) | u32::from((byte >> bit) & 1);
            width += 1;
            if let Some(&symbol) = codes.get(&(width, word)) {
                if symbol == 256 || decoded.len() >= MAX_STRING {
                    return Err(Error::Crypto("QPACK Huffman EOS or decoded bound refused"));
                }
                decoded.push(symbol as u8);
                word = 0;
                width = 0;
            } else if width >= 30 {
                return Err(Error::Crypto("QPACK Huffman code refused"));
            }
        }
    }
    if width > 7 || word != (1u32 << width) - 1 {
        return Err(Error::Crypto("QPACK Huffman padding refused"));
    }
    Ok(decoded)
}

fn qpack_string(
    input: &[u8],
    cursor: &mut usize,
    prefix_bits: u8,
    huffman_flag: u8,
) -> Result<Vec<u8>, Error> {
    let (first, length) = prefixed_int(input, cursor, prefix_bits)?;
    let length = usize::try_from(length)
        .ok()
        .filter(|length| *length <= MAX_STRING)
        .ok_or(Error::Crypto("QPACK string bound exceeded"))?;
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= input.len())
        .ok_or(Error::Crypto("QPACK string truncated"))?;
    let encoded = &input[*cursor..end];
    *cursor = end;
    if first & huffman_flag != 0 {
        decode_huffman(encoded)
    } else {
        Ok(encoded.to_vec())
    }
}

type StaticPseudo = (&'static [u8], &'static [u8]);

fn static_pseudo(index: u64) -> Result<Option<StaticPseudo>, Error> {
    if index > 98 {
        return Err(Error::Crypto("QPACK static index out of range"));
    }
    Ok(match index {
        0 => Some((b":authority", b"")),
        1 => Some((b":path", b"/")),
        15 => Some((b":method", b"CONNECT")),
        16 => Some((b":method", b"DELETE")),
        17 => Some((b":method", b"GET")),
        18 => Some((b":method", b"HEAD")),
        19 => Some((b":method", b"OPTIONS")),
        20 => Some((b":method", b"POST")),
        21 => Some((b":method", b"PUT")),
        22 => Some((b":scheme", b"http")),
        23 => Some((b":scheme", b"https")),
        24 => Some((b":status", b"103")),
        25 => Some((b":status", b"200")),
        26 => Some((b":status", b"304")),
        27 => Some((b":status", b"404")),
        28 => Some((b":status", b"503")),
        63 => Some((b":status", b"100")),
        64 => Some((b":status", b"204")),
        65 => Some((b":status", b"206")),
        66 => Some((b":status", b"302")),
        67 => Some((b":status", b"400")),
        68 => Some((b":status", b"403")),
        69 => Some((b":status", b"421")),
        70 => Some((b":status", b"425")),
        71 => Some((b":status", b"500")),
        _ => None,
    })
}

fn static_pseudo_name(index: u64) -> Result<Option<&'static [u8]>, Error> {
    static_pseudo(index)?;
    Ok(match index {
        0 => Some(b":authority"),
        1 => Some(b":path"),
        15..=21 => Some(b":method"),
        22..=23 => Some(b":scheme"),
        24..=28 | 63..=71 => Some(b":status"),
        _ => None,
    })
}

fn store_pseudo(out: &mut PseudoHeaders, name: &[u8], value: &[u8]) -> Result<(), Error> {
    if !name.starts_with(b":") {
        return Ok(());
    }
    let text = std::str::from_utf8(value)
        .map_err(|_| Error::Crypto("QPACK pseudo value UTF-8 refused"))?;
    match name {
        b":method" if out.method.is_none() => out.method = Some(text.to_string()),
        b":path" if out.path.is_none() => out.path = Some(text.to_string()),
        b":status" if out.status.is_none() => {
            if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
                return Err(Error::Crypto("QPACK status shape refused"));
            }
            out.status = Some(
                text.parse()
                    .map_err(|_| Error::Crypto("QPACK status refused"))?,
            );
        }
        b":scheme" | b":authority" => {}
        name if name.starts_with(b":") => {
            return Err(Error::Crypto("QPACK duplicate or unknown pseudo header"))
        }
        _ => {}
    }
    Ok(())
}

pub fn decode_static(block: &[u8]) -> Result<PseudoHeaders, Error> {
    if block.len() < 2 || block.len() > MAX_FIELD_BLOCK {
        return Err(Error::Crypto("QPACK field block length refused"));
    }
    let mut cursor = 0usize;
    let (_, required_insert_count) = prefixed_int(block, &mut cursor, 8)?;
    let (delta_first, delta_base) = prefixed_int(block, &mut cursor, 7)?;
    if required_insert_count != 0 || delta_first & 0x80 != 0 || delta_base != 0 {
        return Err(Error::Crypto("QPACK dynamic table reference refused"));
    }
    let mut out = PseudoHeaders {
        method: None,
        path: None,
        status: None,
    };
    let mut fields = 0usize;
    let mut decoded_bytes = 0usize;
    let mut regular_seen = false;
    while cursor < block.len() {
        fields += 1;
        if fields > MAX_FIELDS {
            return Err(Error::Crypto("QPACK field count exceeded"));
        }
        let first = block[cursor];
        let (name, value): (Vec<u8>, Vec<u8>) = if first & 0x80 != 0 {
            let (_, index) = prefixed_int(block, &mut cursor, 6)?;
            if first & 0x40 == 0 {
                return Err(Error::Crypto("QPACK dynamic indexed field refused"));
            }
            static_pseudo(index)?
                .map(|(name, value)| (name.to_vec(), value.to_vec()))
                .unwrap_or_default()
        } else if first & 0x40 != 0 {
            let (_, index) = prefixed_int(block, &mut cursor, 4)?;
            if first & 0x10 == 0 {
                return Err(Error::Crypto("QPACK dynamic name reference refused"));
            }
            let name = static_pseudo_name(index)?.unwrap_or(b"").to_vec();
            let value = qpack_string(block, &mut cursor, 7, 0x80)?;
            (name, value)
        } else if first & 0x20 != 0 {
            let name = qpack_string(block, &mut cursor, 3, 0x08)?;
            let value = qpack_string(block, &mut cursor, 7, 0x80)?;
            (name, value)
        } else {
            return Err(Error::Crypto("QPACK post-base/dynamic field refused"));
        };
        decoded_bytes = decoded_bytes
            .checked_add(name.len() + value.len())
            .filter(|total| *total <= 32 * 1024)
            .ok_or(Error::Crypto("QPACK decoded field bound exceeded"))?;
        if name.starts_with(b":") {
            if regular_seen {
                return Err(Error::Crypto("QPACK pseudo header follows regular field"));
            }
        } else {
            regular_seen = true;
        }
        if !name.is_empty() {
            store_pseudo(&mut out, &name, &value)?;
        }
    }
    Ok(out)
}

pub fn verify_post_exchange(request: &[u8], response: &[u8], path: &str) -> Result<(), Error> {
    if !matches!(path, "/short" | "/bulk" | "/idle") {
        return Err(Error::Crypto("selected H3 path not a declared workload"));
    }
    let request = decode_static(request)?;
    let response = decode_static(response)?;
    if request.method.as_deref() != Some("POST")
        || request.path.as_deref() != Some(path)
        || request.status.is_some()
        || response.status != Some(200)
        || response.method.is_some()
        || response.path.is_some()
    {
        return Err(Error::Crypto("selected H3 POST/status QPACK mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_static_post_path_and_response_status() {
        let request = [
            0x00, 0x00, 0xd4, 0x51, 0x06, b'/', b's', b'h', b'o', b'r', b't',
        ];
        assert_eq!(
            decode_static(&request).unwrap(),
            PseudoHeaders {
                method: Some("POST".into()),
                path: Some("/short".into()),
                status: None,
            }
        );
        assert_eq!(
            decode_static(&[0x00, 0x00, 0xd9]).unwrap(),
            PseudoHeaders {
                method: None,
                path: None,
                status: Some(200),
            }
        );
        assert!(verify_post_exchange(&request, &[0x00, 0x00, 0xd9], "/short").is_ok());
        assert!(verify_post_exchange(&request, &[0x00, 0x00, 0xd9], "/bulk").is_err());
        assert!(verify_post_exchange(&request, &[0x00, 0x00, 0xd4], "/short").is_err());
    }

    #[test]
    fn hpack_huffman_decodes_rfc_example_and_refuses_truncation() {
        let encoded = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(decode_huffman(&encoded).unwrap(), b"www.example.com");
        assert!(decode_huffman(&[0xff, 0xff, 0xff, 0xff]).is_err());
        let mut header = vec![0x00, 0x00, 0x50, 0x8c]; // :authority name ref, Huffman value.
        header.extend_from_slice(&encoded);
        assert!(decode_static(&header).is_ok());
        assert!(decode_static(&[0x00, 0x00, 0x50, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn dynamic_qpack_references_and_duplicate_method_are_refused() {
        assert!(decode_static(&[0x01, 0x00, 0xd4]).is_err());
        assert!(decode_static(&[0x00, 0x00, 0x80]).is_err());
        assert!(decode_static(&[0x00, 0x00, 0xd4, 0xd4]).is_err());
        assert!(decode_static(&[0x00]).is_err());
        // RFC 9204 static index 29 is `accept: */*`; even when its value is
        // irrelevant to this witness it must close pseudo-header ordering.
        assert!(decode_static(&[0x00, 0x00, 0xdd, 0xd4]).is_err());
        assert!(decode_static(&[0x00, 0x00, 0x5f, 0x0e, 0x01, b'x', 0xd4]).is_err());
    }
}
