//! Address classification shared by the Rust gate and owned kernel backstop.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const V4_DENY: &[(u32, u8)] = &[
    (0x0000_0000, 8),
    (0x0a00_0000, 8),
    (0x6440_0000, 10),
    (0x7f00_0000, 8),
    (0xa9fe_0000, 16),
    (0xac10_0000, 12),
    (0xc000_0000, 24),
    (0xc000_0200, 24),
    (0xc058_6300, 24),
    (0xc0a8_0000, 16),
    (0xc612_0000, 15),
    (0xc633_6400, 24),
    (0xcb00_7100, 24),
    (0xe000_0000, 4),
    (0xf000_0000, 4),
    (0xa83f_8110, 32), // Azure host service / platform metadata
];
pub(crate) const V6_GLOBAL: (u128, u8) = (0x2000_0000_0000_0000_0000_0000_0000_0000, 3);
pub(crate) const V6_DENY: &[(u128, u8)] = &[
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),
    (0x2002_0000_0000_0000_0000_0000_0000_0000, 16),
    (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20),
];

pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let value = u32::from(ip);
    V4_DENY
        .iter()
        .all(|(network, prefix)| !cidr4(value, *network, *prefix))
}

fn cidr4(value: u32, network: u32, prefix: u8) -> bool {
    let mask = u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0);
    value & mask == network & mask
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let value = u128::from(ip);
    cidr6(value, V6_GLOBAL.0, V6_GLOBAL.1)
        && V6_DENY
            .iter()
            .all(|(network, prefix)| !cidr6(value, *network, *prefix))
}

fn cidr6(value: u128, network: u128, prefix: u8) -> bool {
    let mask = u128::MAX.checked_shl((128 - prefix) as u32).unwrap_or(0);
    value & mask == network & mask
}
