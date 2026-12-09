//! Bounded transport-parameter framing, shared only by the Firefox apply path.
use std::collections::BTreeMap;

fn take(input: &mut &[u8]) -> Result<u64, &'static str> {
    let first = *input.first().ok_or("truncated QUIC integer")?;
    let size = 1 << (first >> 6);
    let raw = input.get(..size).ok_or("truncated QUIC integer")?;
    let n = raw[1..]
        .iter()
        .fold(u64::from(first & 63), |n, b| (n << 8) | u64::from(*b));
    *input = &input[size..];
    Ok(n)
}
pub(super) fn integer(mut raw: &[u8]) -> Result<u64, &'static str> {
    let n = take(&mut raw)?;
    if !raw.is_empty() {
        return Err("trailing QUIC integer bytes");
    }
    Ok(n)
}
pub(super) fn parse(mut input: &[u8]) -> Result<BTreeMap<u64, Vec<u8>>, &'static str> {
    if input.len() > 65535 {
        return Err("QUIC parameter block too large");
    }
    let mut out = BTreeMap::new();
    while !input.is_empty() {
        let id = take(&mut input)?;
        let size = usize::try_from(take(&mut input)?).map_err(|_| "QUIC parameter length")?;
        let raw = input.get(..size).ok_or("truncated QUIC parameter")?;
        if out.insert(id, raw.to_vec()).is_some() {
            return Err("duplicate QUIC parameter");
        }
        input = &input[size..];
    }
    Ok(out)
}
pub(super) fn varint(n: u64) -> Vec<u8> {
    let (size, tag) = if n < 64 {
        (1, 0)
    } else if n < 16384 {
        (2, 0x40)
    } else if n < (1 << 30) {
        (4, 0x80)
    } else {
        (8, 0xc0)
    };
    let mut out = n.to_be_bytes()[8 - size..].to_vec();
    out[0] |= tag;
    out
}
pub(super) fn append(out: &mut Vec<u8>, id: u64, body: &[u8]) {
    out.extend(varint(id));
    out.extend(varint(body.len() as u64));
    out.extend(body);
}
