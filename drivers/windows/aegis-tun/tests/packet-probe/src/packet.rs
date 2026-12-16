//! Answer ICMP echo and reflect TCP/UDP on the isolated documentation
//! prefixes in the guest. Nothing outside these prefixes is accepted.
const V4_LOCAL: [u8; 4] = [192, 0, 2, 1];
const V4_PEER: [u8; 4] = [192, 0, 2, 2];
const V6_LOCAL: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const V6_PEER: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|p| u32::from(p[0]) * 256 + u32::from(*p.get(1).unwrap_or(&0)))
        .sum()
}
fn finish(mut value: u32) -> u16 {
    while value >> 16 != 0 {
        value = (value & 0xffff) + (value >> 16);
    }
    !(value as u16)
}
fn checksum(packet: &mut [u8], offset: usize, initial: u32) {
    packet[offset..offset + 2].fill(0);
    let value = finish(initial + sum(packet));
    packet[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

/// The packet to send back for `input`, or `None` to drop it.
pub fn reply(input: &[u8]) -> Option<Vec<u8>> {
    echo_reply(input).or_else(|| reflect(input))
}

/// Swaps the addresses of a TCP or UDP packet, so a guest connection to the
/// peer address reaches a listener in the same guest through both rings. The
/// swap leaves every checksum valid: each one sums both addresses.
fn reflect(input: &[u8]) -> Option<Vec<u8>> {
    let (protocol, source, length, ours) = match input.first()? >> 4 {
        4 if input.len() >= 28 => (
            input[9],
            12,
            4,
            input[0] == 0x45
                && usize::from(u16::from_be_bytes([input[2], input[3]])) == input.len()
                && u16::from_be_bytes([input[6], input[7]]) & 0xbfff == 0
                && finish(sum(&input[..20])) == 0
                && input[12..16] == V4_LOCAL
                && input[16..20] == V4_PEER,
        ),
        6 if input.len() >= 48 => (
            input[6],
            8,
            16,
            usize::from(u16::from_be_bytes([input[4], input[5]])) + 40 == input.len()
                && input[8..24] == V6_LOCAL
                && input[24..40] == V6_PEER,
        ),
        _ => return None,
    };
    if !ours || input.len() > 1500 || !matches!(protocol, 6 | 17) {
        return None;
    }
    let mut output = input.to_vec();
    output[source..source + length].copy_from_slice(&input[source + length..source + 2 * length]);
    output[source + length..source + 2 * length].copy_from_slice(&input[source..source + length]);
    Some(output)
}

pub fn echo_reply(input: &[u8]) -> Option<Vec<u8>> {
    match input.first()? >> 4 {
        4 => ipv4(input),
        6 => ipv6(input),
        _ => None,
    }
}

fn ipv4(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 28
        || input.len() > 1500
        || input[0] != 0x45
        || usize::from(u16::from_be_bytes([input[2], input[3]])) != input.len()
        || u16::from_be_bytes([input[6], input[7]]) & 0xbfff != 0
        || input[9] != 1
        || input[12..16] != V4_LOCAL
        || input[16..20] != V4_PEER
        || input[20..22] != [8, 0]
        || finish(sum(&input[..20])) != 0
        || finish(sum(&input[20..])) != 0
    {
        return None;
    }
    let mut reply = input.to_vec();
    reply[12..16].copy_from_slice(&V4_PEER);
    reply[16..20].copy_from_slice(&V4_LOCAL);
    reply[8] = 64;
    reply[20] = 0;
    checksum(&mut reply[20..], 2, 0);
    checksum(&mut reply[..20], 10, 0);
    Some(reply)
}

fn ipv6(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 48
        || input.len() > 1500
        || input[6] != 58
        || usize::from(u16::from_be_bytes([input[4], input[5]])) + 40 != input.len()
        || input[8..24] != V6_LOCAL
        || input[24..40] != V6_PEER
        || input[40..42] != [128, 0]
    {
        return None;
    }
    let pseudo = sum(&input[8..40]) + (input.len() - 40) as u32 + 58;
    if finish(pseudo + sum(&input[40..])) != 0 {
        return None;
    }
    let mut reply = input.to_vec();
    reply[8..24].copy_from_slice(&V6_PEER);
    reply[24..40].copy_from_slice(&V6_LOCAL);
    reply[7] = 64;
    reply[40] = 129;
    checksum(&mut reply[40..], 2, pseudo);
    Some(reply)
}

#[cfg(test)]
#[path = "packet_tests.rs"]
mod tests;
