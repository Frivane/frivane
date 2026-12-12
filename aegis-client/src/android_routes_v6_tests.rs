//! IPv6 with local-network access on: only link-local, unique local and
//! multicast addresses may leave the phone outside the tunnel.

use super::*;

fn addr(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

/// The last address of `net/prefix`.
fn end(net: Ipv6Addr, prefix: u8) -> u128 {
    let host = if prefix == 0 {
        u128::MAX
    } else {
        !(u128::MAX << (128 - prefix))
    };
    u128::from(net) | host
}

#[test]
fn nat64_and_every_range_outside_the_local_three_enter_the_tun() {
    for text in [
        // NAT64: these two are 8.8.8.8 and 1.1.1.1 on an IPv6-only network.
        "64:ff9b::808:808",
        "64:ff9b::101:101",
        "64:ff9b:1::1",
        "::ffff:8.8.8.8",
        "100::1",
        "1fff:ffff::1",
        "2000::1",
        "2001:4860:4860::8888",
        "3fff:ffff::1",
        "4000::1",
        "5f00::1",
        "8000::1",
        "fbff:ffff::1",
        "fe00::1",
        "fe7f:ffff::1",
        "fec0::1",
        "feff:ffff::1",
    ] {
        assert!(ipv6_captured(true, addr(text)), "{text} must enter the tun");
    }
}

#[test]
fn the_local_network_stays_reachable() {
    for text in [
        "fc00::1",
        "fd12:3456:789a::1",
        "fdff:ffff::1",
        "fe80::1",
        "febf:ffff::1",
        "ff02::1",
        "ff02::fb",
        "ff0e::1",
        "ffff:ffff::1",
    ] {
        assert!(!ipv6_captured(true, addr(text)), "{text} must stay local");
    }
}

/// The routes and the three bypassed ranges tile the whole address space:
/// no gap, no overlap. A range this list forgets cannot hide.
#[test]
fn routes_and_the_three_local_ranges_cover_everything_once() {
    let mut spans: Vec<(u128, u128)> = ipv6_routes(true)
        .into_iter()
        .chain([
            (addr("fc00::"), 7),
            (addr("fe80::"), 10),
            (addr("ff00::"), 8),
        ])
        .map(|(net, prefix)| (u128::from(net), end(net, prefix)))
        .collect();
    spans.sort_unstable();
    assert_eq!(spans.first().unwrap().0, 0);
    assert_eq!(spans.last().unwrap().1, u128::MAX);
    for pair in spans.windows(2) {
        assert_eq!(pair[0].1 + 1, pair[1].0, "gap or overlap: {pair:x?}");
    }
}

/// `VpnService.Builder.addRoute` refuses an address with host bits set, and
/// the shell refuses the whole interface then.
#[test]
fn every_route_in_the_spec_is_one_the_builder_accepts() {
    let spec = tunnel_spec(true);
    let mut v6 = 0;
    for line in spec.lines().filter(|line| line.starts_with("route ")) {
        let parts: Vec<&str> = line.split(' ').collect();
        assert_eq!(parts.len(), 3, "{line}");
        let Ok(net) = parts[1].parse::<Ipv6Addr>() else {
            continue;
        };
        let prefix: u8 = parts[2].parse().unwrap();
        assert!((1..=128).contains(&prefix), "{line}");
        assert_eq!(
            u128::from(net) & end(Ipv6Addr::UNSPECIFIED, prefix),
            0,
            "{line}"
        );
        assert!(!net.is_loopback(), "{line}");
        v6 += 1;
    }
    assert!((1..=16).contains(&v6), "{v6} IPv6 routes");
    assert_eq!(ipv6_routes(false), vec![(Ipv6Addr::UNSPECIFIED, 0)]);
    assert!(tunnel_spec(false).ends_with("route 0.0.0.0 0\nroute :: 0"));
}
