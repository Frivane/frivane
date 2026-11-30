//! Bounded classic-pcap projection. No dissector, subprocess, filter, address or
//! payload leaves this module. The common gate must authenticate the raw bytes
//! and the capture interval/loss counters independently; pcap has no such proof.
use super::law::Capture;
use sha2::{Digest, Sha256};

pub(super) fn verify(capture: &Capture) -> Result<(), &'static str> {
    let hex = &capture.pcap_hex;
    if hex.len() < 48 || hex.len() > 32 * 1024 * 1024 || !hex.len().is_multiple_of(2) {
        return Err("poisson_pcap_size_or_encoding");
    }
    let nibble = |b| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("poisson_pcap_size_or_encoding"),
    };
    let raw: Vec<u8> = hex
        .as_bytes()
        .chunks_exact(2)
        .map(|b| Ok(nibble(b[0])? * 16 + nibble(b[1])?))
        .collect::<Result<_, &'static str>>()?;
    if format!("{:x}", Sha256::digest(&raw)) != capture.retained_capture_sha256 {
        return Err("poisson_pcap_digest_mismatch");
    }
    let (little, scale) = match raw[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, 1000u64),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, 1000),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, 1),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, 1),
        _ => return Err("poisson_classic_pcap_required"),
    };
    let u32_at = |offset| {
        let b: [u8; 4] = raw[offset..offset + 4].try_into().unwrap();
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let version = if little { [2, 0, 4, 0] } else { [0, 2, 0, 4] };
    let snaplen = u32_at(16);
    if raw[4..8] != version
        || raw[8..16] != [0; 8]
        || snaplen == 0
        || snaplen > 262_144
        || !matches!(u32_at(20), 1 | 101 | 113 | 276)
    {
        return Err("poisson_unsupported_pcap_header");
    }
    let mut offset = 24usize;
    let mut index = 0;
    while offset < raw.len() {
        if raw.len() - offset < 16 {
            return Err("poisson_truncated_pcap");
        }
        let sec = u64::from(u32_at(offset));
        let fraction = u64::from(u32_at(offset + 4));
        let included = u32_at(offset + 8);
        let original = u32_at(offset + 12);
        if fraction >= 1_000_000_000 / scale
            || included == 0
            || included != original
            || included > snaplen
        {
            return Err("poisson_truncated_or_invalid_pcap_packet");
        }
        offset = offset
            .checked_add(16 + included as usize)
            .ok_or("poisson_truncated_pcap")?;
        if offset > raw.len() {
            return Err("poisson_truncated_pcap");
        }
        let at_ns = (sec * 1_000_000_000 + fraction * scale)
            .checked_sub(capture.origin_unix_ns)
            .ok_or("poisson_pcap_origin_mismatch")?;
        let row = capture
            .packets
            .get(index)
            .ok_or("poisson_pcap_packet_population_mismatch")?;
        if row.at_ns != at_ns || row.bytes != original {
            return Err("poisson_pcap_packet_projection_mismatch");
        }
        index += 1;
    }
    if index != capture.packets.len() {
        return Err("poisson_pcap_packet_population_mismatch");
    }
    Ok(())
}
