use super::common::{need, Cursor, Result};
use aegis_quic_boring::crypto::{header::aes_hp_mask, initial::client_initial};
use ring::aead;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct Packet {
    pub number: u64,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub width: usize,
    pub size: usize,
    pub plain: usize,
    pub crypto: Vec<(usize, Vec<u8>)>,
    pub pings: usize,
    pub padding: usize,
    pub close: bool,
}

pub fn decode(raw: &[u8]) -> Result<Packet> {
    let mut r = Cursor::new(raw);
    let first = r.number(1)?;
    need(first & 0xf0 == 0xc0 && r.number(4)? == 1, "quic_v1_initial")?;
    let dcid = r.vector(1)?.to_vec();
    let scid = r.vector(1)?.to_vec();
    need(dcid.len() == 8 && scid.is_empty(), "quic_cids")?;
    let token = r.at;
    need(r.varint()? == 0 && r.at - token == 1, "quic_token")?;
    let at = r.at;
    let length = r.varint()? as usize;
    need(
        r.at - at == 2 && r.at.checked_add(length) == Some(raw.len()),
        "quic_length",
    )?;
    let pn_at = r.at;
    let sample = r.take(20)?;
    let keys = client_initial(&dcid);
    let mut sample_block = [0; 16];
    sample_block.copy_from_slice(&sample[4..20]);
    let mask = aes_hp_mask(&keys.hp, &sample_block);
    let first = (first as u8) ^ (mask[0] & 15);
    let width = usize::from(first & 3) + 1;
    need(first & 0xfc == 0xc0, "quic_reserved")?;
    let mut header = raw[..pn_at + width].to_vec();
    header[0] = first;
    let mut number = 0;
    for n in 0..width {
        header[pn_at + n] ^= mask[n + 1];
        number = number * 256 + u64::from(header[pn_at + n]);
    }
    let mut iv = keys.iv;
    for (dst, src) in iv[4..].iter_mut().zip(number.to_be_bytes()) {
        *dst ^= src;
    }
    let key = aead::UnboundKey::new(&aead::AES_128_GCM, &keys.key)
        .map_err(|_| std::io::Error::other("initial_key"))?;
    let mut ciphertext = raw[header.len()..].to_vec();
    let plain = aead::LessSafeKey::new(key)
        .open_in_place(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(&header),
            &mut ciphertext,
        )
        .map_err(|_| std::io::Error::other("initial_aead"))?;
    let mut packet = Packet {
        number,
        dcid,
        scid,
        width,
        size: raw.len(),
        plain: plain.len(),
        crypto: Vec::new(),
        pings: 0,
        padding: 0,
        close: false,
    };
    frames(&mut packet, plain)?;
    Ok(packet)
}

fn frames(packet: &mut Packet, plain: &[u8]) -> Result<()> {
    let mut f = Cursor::new(plain);
    while f.at < plain.len() {
        match f.varint()? {
            0 => packet.padding += 1,
            1 => packet.pings += 1,
            6 => {
                let off = f.varint()?;
                let len = f.varint()?;
                need(off < 65536 && len > 0 && off + len <= 65536, "crypto_range")?;
                packet
                    .crypto
                    .push((off as usize, f.take(len as usize)?.to_vec()));
            }
            0x1c => {
                f.varint()?;
                f.varint()?;
                let n = f.varint()?;
                need(n <= 4096, "close_reason")?;
                f.take(n as usize)?;
                packet.close = true;
            }
            _ => return Err(std::io::Error::other("initial_frame")),
        }
    }
    Ok(())
}

pub fn framed(raw: &[u8]) -> Result<Vec<Vec<u8>>> {
    need(!raw.is_empty() && raw.len() <= 256 * 1024, "trace_size")?;
    let mut c = Cursor::new(raw);
    let mut out = Vec::new();
    while c.at < raw.len() {
        need(out.len() < 32, "trace_count")?;
        let packet = c.vector(2)?;
        need((40..=65507).contains(&packet.len()), "framed_datagram_size")?;
        out.push(packet.to_vec());
    }
    Ok(out)
}

fn width(n: usize) -> usize {
    if n < 64 {
        1
    } else if n < 16384 {
        2
    } else {
        4
    }
}
fn cost(off: usize, n: usize) -> usize {
    1 + width(off) + width(n)
}

pub fn hello(packets: &[Packet]) -> Result<Vec<u8>> {
    let mut bytes = BTreeMap::new();
    for packet in packets {
        for (off, raw) in &packet.crypto {
            for (n, byte) in raw.iter().enumerate() {
                need(bytes.insert(off + n, *byte).is_none(), "crypto_overlap")?;
            }
        }
    }
    let out = bytes.values().copied().collect::<Vec<_>>();
    need(
        bytes.keys().copied().eq(0..bytes.len()) && out.len() >= 4,
        "crypto_gap",
    )?;
    let mut c = Cursor::new(&out);
    need(
        c.number(1)? == 1 && c.number(3)? + 4 == out.len(),
        "quic_hello_size",
    )?;
    Ok(out)
}

pub fn hello_family(reference: &[u8], observed: &[u8]) -> Result<()> {
    use aegis_quic_boring::fingerprint::clienthello::{is_grease, parse, ClientHello};
    fn normalize(mut h: ClientHello) -> ClientHello {
        for list in [
            &mut h.cipher_suites,
            &mut h.supported_versions,
            &mut h.supported_groups,
            &mut h.signature_algorithms,
        ] {
            for value in list {
                if is_grease(*value) {
                    *value = 0x0a0a;
                }
            }
        }
        for value in &mut h.extensions {
            if is_grease(*value) {
                *value = 0x0a0a;
            }
        }
        h.extensions.sort_unstable();
        h
    }
    let a = parse(reference).map_err(|_| std::io::Error::other("reference_quic_hello"))?;
    let b = parse(observed).map_err(|_| std::io::Error::other("observed_quic_hello"))?;
    need(normalize(a) == normalize(b), "quic_hello_core_family")
}

fn runs(packet: &Packet) -> Result<Vec<(usize, usize)>> {
    let mut leaves = packet
        .crypto
        .iter()
        .map(|(o, b)| (*o, b.len()))
        .collect::<Vec<_>>();
    leaves.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (off, n) in leaves {
        if let Some(last) = out.last_mut() {
            need(off >= last.0 + last.1, "crypto_overlap")?;
            if off == last.0 + last.1 {
                last.1 += n;
                continue;
            }
        }
        out.push((off, n));
    }
    Ok(out)
}

fn budget(p: &Packet) -> Result<()> {
    let base = runs(p)?;
    let splits = p.crypto.len() - base.len();
    let initial = base.iter().map(|(o, n)| n + cost(*o, *n)).sum::<usize>();
    let used = p
        .crypto
        .iter()
        .map(|(o, b)| b.len() + cost(*o, b.len()))
        .sum::<usize>();
    need(
        splits <= 10 && used <= p.plain && initial <= used,
        "split_budget",
    )?;
    let after = p.plain - used;
    let end = base
        .last()
        .map(|(o, n)| o + n)
        .ok_or_else(|| std::io::Error::other("missing_crypto"))?;
    let threshold = cost(end, end - base[0].0);
    if p.plain > initial && splits == 0 {
        need(
            p.plain - initial < threshold || base.iter().any(|(_, n)| *n == 1),
            "missing_split",
        )?;
    }
    if splits > 0 {
        let mut leaves = p
            .crypto
            .iter()
            .map(|(o, b)| (*o, b.len()))
            .collect::<Vec<_>>();
        leaves.sort_unstable();
        let last = leaves
            .windows(2)
            .filter(|w| w[0].0 + w[0].1 == w[1].0)
            .map(|w| cost(w[0].0, w[0].1) + cost(w[1].0, w[1].1) - cost(w[0].0, w[0].1 + w[1].1))
            .max()
            .ok_or_else(|| std::io::Error::other("split_parent"))?;
        need(after + last >= threshold, "split_final_budget")?;
    }
    if splits == 1 {
        need(
            after < threshold || p.crypto.iter().any(|(_, b)| b.len() == 1),
            "single_split_budget",
        )?;
    }
    need(
        p.padding + p.pings == after
            && if after < 2 {
                p.pings == after
            } else {
                (2..=10.min(after)).contains(&p.pings)
            },
        "ping_padding",
    )
}

pub fn shape(packets: &[Packet]) -> Result<Vec<u8>> {
    need(packets.len() == 2, "original_packet_count")?;
    let raw = hello(packets)?;
    let head = runs(&packets[0])?;
    let middle = runs(&packets[1])?;
    need(
        head.len() == 2
            && head[0].0 == 0
            && (55..=86).contains(&head[0].1)
            && head[1].0 + head[1].1 == raw.len()
            && middle == [(head[0].1, head[1].0 - head[0].1)],
        "head_suffix_middle",
    )?;
    let m = cost(raw.len() - 1, raw.len());
    need(packets[0].plain > m, "first_plain_budget")?;
    need(
        head[0].1 + head[1].1
            == (raw.len() + m).div_ceil((raw.len() + m).div_ceil(packets[0].plain - m)) - m,
        "balanced_budget",
    )?;
    for (index, p) in packets.iter().enumerate() {
        need(
            p.size == 1250
                && p.dcid.len() == 8
                && p.dcid == packets[0].dcid
                && p.scid.is_empty()
                && p.number == (index + 1) as u64
                && (1..=4).contains(&p.width)
                && p.plain == 1250 - 16 - 18 - p.width
                && !p.close,
            "initial_shape",
        )?;
        budget(p)?;
    }
    Ok(raw)
}

pub fn timing(packets: &[Packet], times_ms: &[u64], ended_ms: u64) -> Result<()> {
    need(
        (5..=6).contains(&packets.len()) && packets.len() == times_ms.len(),
        "probe_count",
    )?;
    for (p, pn) in packets.iter().zip([1, 2, 4, 6, 8]) {
        need(
            p.number == pn
                && p.size == 1250
                && !p.close
                && p.dcid == packets[0].dcid
                && p.crypto.len() <= 12,
            "probe_shape",
        )?;
    }
    for (n, lo, hi) in [(2, 150, 600), (3, 650, 1300), (4, 1650, 2700)] {
        need((lo..=hi).contains(&times_ms[n]), "probe_timing")?;
    }
    if let Some(close) = packets.get(5) {
        need(
            close.close
                && close.crypto.is_empty()
                && close.number > 8
                && close.dcid == packets[0].dcid
                && (3500..=4900).contains(&times_ms[5]),
            "close_event",
        )?;
    }
    need(
        times_ms.windows(2).all(|w| w[0] <= w[1]) && (3500..=4900).contains(&ended_ms),
        "failure_timing",
    )
}
