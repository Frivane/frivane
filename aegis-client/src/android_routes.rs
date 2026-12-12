//! Routes the Android VpnService installs. Private subnets and mDNS stay off
//! the tun when local-network access is on (the default). CGNAT, documentation
//! ranges and the fake-IP pool stay on the tun in both modes. For IPv6 only
//! link-local, unique local and multicast addresses stay off it: NAT64 and
//! every other range enter the tun.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use aegis_core::tunnel_policy::{ANCHOR_V4, CLIENT_V4, CLIENT_V6};

const MTU: u16 = 1280;

/// Whether the tun answers AAAA questions itself (NODATA) instead of sending
/// each one through the relay. The engine already answers A with a fake
/// address and the relay resolves the name, so a relayed AAAA only delays
/// the lookup: one new inner session per question, two round trips to the
/// relay on a warm carrier and five on a cold one. The system resolver
/// waits for the AAAA answer before it returns the A answer it already has.
/// IPv6 literals still enter the tun and reach the relay.
pub fn dns_ipv4_only() -> bool {
    true
}

/// The resolver the relay forwards the remaining DNS questions to, from the
/// signed public bundle: the top-level `dns_upstream`, else the signed
/// `macos_packet.dns_upstream` of the same full-wide profile. Both are bound
/// by the profile digest. Without either the session keeps its old fallback.
pub fn bundle_dns_upstream(bundle: &serde_json::Value) -> Option<SocketAddr> {
    let field = |value: &serde_json::Value| {
        value
            .get("dns_upstream")
            .and_then(|text| text.as_str())
            .and_then(parse_resolver)
    };
    field(bundle).or_else(|| bundle.get("macos_packet").and_then(field))
}

/// A resolver address the relay may be asked to reach. The relay refuses
/// loopback targets, so a loopback resolver is never chosen.
pub fn parse_resolver(text: &str) -> Option<SocketAddr> {
    let addr: SocketAddr = text.trim().parse().ok()?;
    let ip = addr.ip();
    if addr.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return None;
    }
    Some(addr)
}

/// IPv4 ranges that bypass the tun while local-network access is on.
const PRIVATE_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// IPv6 ranges that bypass the tun while local-network access is on. Nothing
/// else does: `64:ff9b::/96` (NAT64) reaches the public IPv4 internet, so a
/// list of captured ranges instead of bypassed ones would leave it outside.
const LOCAL_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

pub fn tunnel_spec(lan_access: bool) -> String {
    let mut lines = vec![
        format!("mtu {MTU}"),
        format!("addr {CLIENT_V4} 32"),
        format!("addr {CLIENT_V6} 128"),
        format!("dns {ANCHOR_V4}"),
    ];
    if lan_access {
        for (addr, prefix) in ipv4_routes(true) {
            lines.push(format!("route {addr} {prefix}"));
        }
    } else {
        lines.push("route 0.0.0.0 0".to_string());
    }
    for (addr, prefix) in ipv6_routes(lan_access) {
        lines.push(format!("route {addr} {prefix}"));
    }
    lines.join("\n")
}

pub fn ipv4_routes(lan_access: bool) -> Vec<(Ipv4Addr, u8)> {
    if !lan_access {
        return vec![(Ipv4Addr::UNSPECIFIED, 0)];
    }
    let mut spans = vec![(0u64, u64::from(u32::MAX))];
    for (addr, prefix) in PRIVATE_V4 {
        let (cut_start, cut_end) = cidr_bounds(u32::from(*addr), *prefix);
        let mut next = Vec::new();
        for (start, end) in spans {
            if cut_end < start || cut_start > end {
                next.push((start, end));
                continue;
            }
            if cut_start > start {
                next.push((start, cut_start - 1));
            }
            if cut_end < end {
                next.push((cut_end + 1, end));
            }
        }
        spans = next;
    }
    let mut routes = Vec::new();
    for (start, end) in spans {
        routes.extend(prefixes_covering(start, end));
    }
    routes
}

pub fn ipv4_captured(lan_access: bool, addr: Ipv4Addr) -> bool {
    let ip = u32::from(addr);
    ipv4_routes(lan_access).into_iter().any(|(net, prefix)| {
        let mask = prefix_mask(prefix);
        ip & mask == u32::from(net) & mask
    })
}

pub fn ipv6_routes(lan_access: bool) -> Vec<(Ipv6Addr, u8)> {
    let mut routes = Vec::new();
    let bypassed = if lan_access { LOCAL_V6 } else { &[] };
    cover_v6(0, 0, bypassed, &mut routes);
    routes
}

pub fn ipv6_captured(lan_access: bool, addr: Ipv6Addr) -> bool {
    ipv6_routes(lan_access)
        .into_iter()
        .any(|(net, prefix)| in_v6(u128::from(addr), net, prefix))
}

/// The largest prefixes inside `net/prefix` that touch none of `bypassed`.
fn cover_v6(net: u128, prefix: u8, bypassed: &[(Ipv6Addr, u8)], out: &mut Vec<(Ipv6Addr, u8)>) {
    if bypassed
        .iter()
        .any(|(hole, len)| *len <= prefix && in_v6(net, *hole, *len))
    {
        return;
    }
    let here = Ipv6Addr::from(net);
    if !bypassed
        .iter()
        .any(|(hole, _)| in_v6(u128::from(*hole), here, prefix))
    {
        out.push((here, prefix));
        return;
    }
    // A hole lies strictly inside, so `prefix` is shorter than its length.
    cover_v6(net, prefix + 1, bypassed, out);
    cover_v6(net | 1 << (127 - prefix), prefix + 1, bypassed, out);
}

fn in_v6(addr: u128, net: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    addr & mask == u128::from(net) & mask
}

fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn cidr_bounds(addr: u32, prefix: u8) -> (u64, u64) {
    let mask = prefix_mask(prefix);
    let start = u64::from(addr & mask);
    let end = u64::from(addr | !mask);
    (start, end)
}

fn prefixes_covering(mut start: u64, end: u64) -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    while start <= end {
        let align = if start == 0 {
            32u32
        } else {
            start.trailing_zeros().min(32)
        };
        let mut size = align;
        while start + (1u64 << size) - 1 > end {
            size -= 1;
        }
        out.push((Ipv4Addr::from(start as u32), (32 - size) as u8));
        let next = start + (1u64 << size);
        if next > u64::from(u32::MAX) {
            break;
        }
        start = next;
    }
    out
}

#[cfg(test)]
#[path = "android_routes_v6_tests.rs"]
mod v6_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn covered(routes: &[(Ipv4Addr, u8)]) -> u64 {
        routes.iter().map(|(_, prefix)| 1u64 << (32 - prefix)).sum()
    }

    #[test]
    fn local_network_on_keeps_private_and_multicast_off_the_tun() {
        let routes = ipv4_routes(true);
        assert!(routes.len() < 64, "too many routes: {}", routes.len());
        let excluded = (1u64 << 24) * 3 + (1u64 << 16) * 2 + (1u64 << 20) + (1u64 << 28) * 2;
        assert_eq!(covered(&routes), (1u64 << 32) - excluded);
        for addr in [
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 255),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(240, 0, 0, 1),
        ] {
            assert!(!ipv4_captured(true, addr), "{addr} must stay local");
        }
        for addr in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 255),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 19, 255, 2),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(172, 32, 0, 1),
        ] {
            assert!(ipv4_captured(true, addr), "{addr} must enter the tun");
        }
        assert!(!ipv6_captured(true, "fe80::1".parse().unwrap()));
        assert!(!ipv6_captured(
            true,
            "fd00:ae61::1".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(!ipv6_captured(true, "ff02::fb".parse().unwrap()));
        assert!(ipv6_captured(true, "2001:db8::1".parse().unwrap()));
        let spec = tunnel_spec(true);
        assert!(spec.contains("mtu 1280"));
        assert!(spec.contains("addr 198.19.255.1 32"));
        assert!(spec.contains("addr fd00:ae61::1 128"));
        assert!(spec.contains("dns 198.19.255.2"));
        assert!(!spec.contains("route 0.0.0.0 0"));
        assert!(!spec.contains("route 10."));
        assert!(!spec.contains("route 100.64"));
    }

    /// The live public bundle (7 November) carries its resolver only in
    /// `macos_packet`. Without it Android fell back to 127.0.0.1:9, which
    /// the relay refuses, so every relayed question came back SERVFAIL.
    #[test]
    fn bundle_resolver_falls_back_to_the_signed_packet_resolver() {
        let packet_only = serde_json::json!({
            "macos_packet": {"mtu": 1280, "dns_upstream": "198.51.100.53:53"}
        });
        assert_eq!(
            bundle_dns_upstream(&packet_only),
            Some("198.51.100.53:53".parse().unwrap())
        );
        let both = serde_json::json!({
            "dns_upstream": "192.0.2.53:53",
            "macos_packet": {"dns_upstream": "198.51.100.53:53"}
        });
        assert_eq!(
            bundle_dns_upstream(&both),
            Some("192.0.2.53:53".parse().unwrap())
        );
        let unusable_top = serde_json::json!({
            "dns_upstream": "0.0.0.0:53",
            "macos_packet": {"dns_upstream": "198.51.100.53:53"}
        });
        assert_eq!(
            bundle_dns_upstream(&unusable_top),
            Some("198.51.100.53:53".parse().unwrap())
        );
        assert_eq!(bundle_dns_upstream(&serde_json::json!({})), None);
    }

    #[test]
    fn resolver_refuses_addresses_the_relay_cannot_use() {
        for text in [
            "0.0.0.0:53",
            "224.0.0.1:53",
            "198.51.100.53:0",
            "127.0.0.1:53",
            "[::1]:53",
            "not an address",
        ] {
            assert_eq!(parse_resolver(text), None, "{text}");
        }
        assert_eq!(
            parse_resolver(" 9.9.9.9:53 "),
            Some("9.9.9.9:53".parse().unwrap())
        );
    }

    #[test]
    fn android_answers_aaaa_on_the_device() {
        assert!(dns_ipv4_only());
    }

    #[test]
    fn local_network_off_captures_everything() {
        assert_eq!(ipv4_routes(false), vec![(Ipv4Addr::UNSPECIFIED, 0)]);
        assert!(ipv4_captured(false, Ipv4Addr::new(10, 1, 2, 3)));
        assert!(ipv4_captured(false, Ipv4Addr::new(192, 168, 0, 1)));
        assert!(ipv6_captured(false, "fe80::1".parse().unwrap()));
        let spec = tunnel_spec(false);
        assert!(spec.contains("route 0.0.0.0 0"));
        assert!(spec.contains("route :: 0"));
    }
}
