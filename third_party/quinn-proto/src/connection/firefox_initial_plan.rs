//! Q3 planner: neqo's CRYPTO layout of the first ClientHello flight
//! (`sni_slicing`). Pure: byte ranges per packet, no I/O. Called once per
//! connection by the writer in `firefox_initial_flight.rs`.
//!
//! With SNI: cut at the middle of the host name; `limit = len / ceil(len /
//! packet_limit)`; the first packet carries the right part cut from the front
//! to `limit` and then the left part cut to `limit`; the bytes between follow
//! in order. Without SNI: in order, `packet_limit` bytes per packet.

/// One CRYPTO frame: offset and length in the ClientHello.
pub(crate) type Chunk = (usize, usize);

/// Offset and length of the SNI host name in a ClientHello handshake
/// message, or `None` without a well-formed `server_name`.
pub(crate) fn sni_host(hello: &[u8]) -> Option<(usize, usize)> {
    let u16_at = |at: usize| -> Option<usize> {
        Some((usize::from(*hello.get(at)?) << 8) | usize::from(*hello.get(at + 1)?))
    };
    if hello.first() != Some(&1) {
        return None;
    }
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(*hello.get(at)?);
    at += 2 + u16_at(at)?;
    at += 1 + usize::from(*hello.get(at)?);
    let end = at + 2 + u16_at(at)?;
    at += 2;
    while at + 4 <= end.min(hello.len()) {
        let (kind, size) = (u16_at(at)?, u16_at(at + 2)?);
        if kind == 0 {
            // list length (2), name type (1), name length (2), name
            let length = u16_at(at + 4 + 3)?;
            let host = at + 4 + 5;
            return (hello.get(at + 4 + 2) == Some(&0) && host + length <= hello.len())
                .then_some((host, length));
        }
        at += 4 + size;
    }
    None
}

/// CRYPTO chunks per packet for a ClientHello of `len` bytes whose host
/// name is `sni` (offset, length), with at most `packet_limit` CRYPTO bytes
/// per packet. Every byte is covered exactly once.
pub(crate) fn slices(
    len: usize,
    sni: Option<(usize, usize)>,
    packet_limit: usize,
) -> Vec<Vec<Chunk>> {
    assert!(packet_limit > 0, "packet limit");
    let in_order = |from: usize, to: usize| -> Vec<Vec<Chunk>> {
        (from..to)
            .step_by(packet_limit)
            .map(|at| vec![(at, packet_limit.min(to - at))])
            .collect()
    };
    let Some((host, host_len)) = sni.filter(|(host, n)| host + n <= len) else {
        return in_order(0, len);
    };
    let mid = host + host_len / 2;
    let limit = len / len.div_ceil(packet_limit);
    let left = (0, mid.min(limit));
    let right_len = (len - mid).min(limit);
    let right = (len - right_len, right_len);
    let mut packets = vec![[right, left]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .collect::<Vec<_>>()];
    packets.extend(in_order(left.1, right.0));
    packets
}
