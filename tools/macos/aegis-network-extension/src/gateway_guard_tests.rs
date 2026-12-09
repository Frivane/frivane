use super::*;

const CLIENT_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const OTHER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const MS: u64 = 1_000_000;

#[test]
fn gateway_followup_boot_guard_blocks_even_with_open_tunnel_gate() {
    use crate::leak_guard::{filter_packet_gated, Counters, Gate};
    let tunnel = Gate::new();
    let guard = GatewayGuard::new();
    guard.bootstrap(true);
    let frame = ether(
        CLIENT_MAC,
        0x0800,
        &v4("192.168.2.7", "8.8.8.8", 17, 40000, 53),
    );
    for iface in [
        b"en8".as_slice(),
        b"en7",
        b"bridge100",
        b"vmenet0",
        b"utun19",
        b"ipsec0",
    ] {
        assert_eq!(
            filter_packet_gated(
                &tunnel,
                &guard,
                &Counters::new(),
                Some(iface),
                1,
                &frame,
                || 1
            ),
            Verdict::Drop
        );
    }
    guard.bootstrap(false);
    assert_eq!(
        filter_packet_gated(
            &tunnel,
            &guard,
            &Counters::new(),
            Some(b"en8"),
            1,
            &frame,
            || 1
        ),
        Verdict::Allow
    );
}

fn ip(text: &str) -> Ipv4Addr {
    text.parse().unwrap()
}

fn config(macs: Vec<[u8; 6]>) -> GuardConfig {
    GuardConfig {
        members: vec![Member {
            name: "en8".into(),
            macs,
        }],
        clients: vec![(ip("192.168.2.0"), 24)],
        own: [ip("192.168.2.1"), ip("192.168.2.0"), ip("192.168.2.255")],
    }
}

fn ether(source: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0xff; 6];
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn v4(src: &str, dst: &str, proto: u8, sport: u16, dport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&ip(src).octets());
    p[16..20].copy_from_slice(&ip(dst).octets());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p
}

fn guard(macs: Vec<[u8; 6]>, renewed_at: Option<u64>) -> GatewayGuard {
    let guard = GatewayGuard::new();
    guard.configure(&config(macs));
    if let Some(at) = renewed_at {
        guard.renew(at);
    }
    guard
}

fn judge_on(
    guard: &GatewayGuard,
    name: &str,
    direction: Direction,
    frame: &[u8],
    now: u64,
) -> Option<(Verdict, GuardReason)> {
    guard.verdict(Some(name.as_bytes()), direction, frame, || now)
}

#[test]
fn gateway_guard_off_never_applies() {
    let off = GatewayGuard::new();
    let frame = ether(
        CLIENT_MAC,
        0x0800,
        &v4("192.168.2.7", "93.184.216.34", 6, 40000, 443),
    );
    assert!(!off.applies(Some(b"en8")));
    assert_eq!(
        off.verdict(Some(b"en8"), Direction::Inbound, &frame, || panic!(
            "no clock while off"
        )),
        None
    );
    // Configured, but another interface: not a member.
    let on = guard(vec![], Some(10 * MS));
    assert_eq!(
        judge_on(&on, "en7", Direction::Inbound, &frame, 10 * MS),
        None
    );
    assert_eq!(on.verdict(None, Direction::Inbound, &frame, || 0), None);
    // A scope with no physical member leaves the allowance off.
    let bridge_only = GatewayGuard::new();
    bridge_only.configure(&GuardConfig {
        members: vec![],
        ..config(vec![])
    });
    assert!(!bridge_only.applies(Some(b"en8")));
    on.close();
    assert!(!on.applies(Some(b"en8")));
}

#[test]
fn gateway_guard_admitted_member_matrix() {
    let t = 10_000 * MS;
    let g = guard(vec![], Some(t));
    let cases: Vec<(Direction, Vec<u8>, Verdict, GuardReason)> = vec![
        // A client's TCP to the Internet, and the reply.
        (
            Direction::Inbound,
            ether(
                CLIENT_MAC,
                0x0800,
                &v4("192.168.2.7", "93.184.216.34", 6, 40000, 443),
            ),
            Verdict::Allow,
            GuardReason::Client,
        ),
        (
            Direction::Outbound,
            ether(
                CLIENT_MAC,
                0x0800,
                &v4("93.184.216.34", "192.168.2.7", 6, 443, 40000),
            ),
            Verdict::Allow,
            GuardReason::Client,
        ),
        // DHCP both ways.
        (
            Direction::Inbound,
            ether(
                CLIENT_MAC,
                0x0800,
                &v4("0.0.0.0", "255.255.255.255", 17, 68, 67),
            ),
            Verdict::Allow,
            GuardReason::Dhcp,
        ),
        (
            Direction::Outbound,
            ether(
                CLIENT_MAC,
                0x0800,
                &v4("192.168.2.1", "192.168.2.7", 17, 67, 68),
            ),
            Verdict::Allow,
            GuardReason::Dhcp,
        ),
        // Link control.
        (
            Direction::Inbound,
            ether(CLIENT_MAC, 0x0806, &[0, 1, 8, 0, 6, 4, 0, 1]),
            Verdict::Allow,
            GuardReason::LinkControl,
        ),
        // An unlisted or spoofed source; the bridge's own address.
        (
            Direction::Inbound,
            ether(
                CLIENT_MAC,
                0x0800,
                &v4("192.168.3.7", "93.184.216.34", 6, 40000, 443),
            ),
            Verdict::Drop,
            GuardReason::NotAdmitted,
        ),
        (
            Direction::Inbound,
            ether(
                CLIENT_MAC,
                0x0800,
                &v4("192.168.2.1", "93.184.216.34", 6, 40000, 443),
            ),
            Verdict::Drop,
            GuardReason::NotAdmitted,
        ),
        // IPv6 data and non-IP.
        (
            Direction::Inbound,
            ether(CLIENT_MAC, 0x86dd, &[0x60, 0, 0, 0, 0, 8, 17, 64]),
            Verdict::Drop,
            GuardReason::Ipv6,
        ),
        (
            Direction::Inbound,
            ether(CLIENT_MAC, 0x88cc, &[0; 20]),
            Verdict::Drop,
            GuardReason::Other,
        ),
        // A truncated IPv4 header.
        (
            Direction::Inbound,
            ether(CLIENT_MAC, 0x0800, &[0x45, 0, 0, 40]),
            Verdict::Drop,
            GuardReason::Malformed,
        ),
    ];
    for (direction, frame, verdict, reason) in cases {
        assert_eq!(
            judge_on(&g, "en8", direction, &frame, t + MS),
            Some((verdict, reason)),
            "{reason:?}"
        );
    }
    // IPv6 neighbour discovery passes (hop limit 255, ICMPv6 135).
    let mut nd = vec![0x60, 0, 0, 0, 0, 24, 58, 255];
    nd.resize(40, 0);
    nd.push(135);
    nd.resize(64, 0);
    assert_eq!(
        judge_on(
            &g,
            "en8",
            Direction::Inbound,
            &ether(CLIENT_MAC, 0x86dd, &nd),
            t
        ),
        Some((Verdict::Allow, GuardReason::Nd))
    );
    let counters = g.counters();
    assert!(counters[GuardReason::Client as usize] == 2 && counters[GuardReason::Nd as usize] == 1);
}

#[test]
fn gateway_guard_not_admitted_keeps_only_the_local_lan() {
    let t = 10_000 * MS;
    // Lease lapsed (501 ms) and never renewed.
    for g in [guard(vec![], Some(t)), guard(vec![], None)] {
        let now = t + 501 * MS;
        let out = ether(
            CLIENT_MAC,
            0x0800,
            &v4("192.168.2.7", "93.184.216.34", 6, 40000, 443),
        );
        assert_eq!(
            judge_on(&g, "en8", Direction::Inbound, &out, now),
            Some((Verdict::Drop, GuardReason::NotAdmitted))
        );
        // The Mac's own LAN address, broadcast and multicast still pass.
        for dst in [
            "192.168.2.1",
            "192.168.2.255",
            "255.255.255.255",
            "224.0.0.251",
        ] {
            let local = ether(CLIENT_MAC, 0x0800, &v4("192.168.2.7", dst, 17, 5353, 5353));
            assert_eq!(
                judge_on(&g, "en8", Direction::Inbound, &local, now),
                Some((Verdict::Allow, GuardReason::Local)),
                "{dst}"
            );
        }
        // The Mac's reply to a client.
        let reply = ether(
            CLIENT_MAC,
            0x0800,
            &v4("192.168.2.1", "192.168.2.7", 6, 22, 50000),
        );
        assert_eq!(
            judge_on(&g, "en8", Direction::Outbound, &reply, now),
            Some((Verdict::Allow, GuardReason::Local))
        );
    }
}

#[test]
fn gateway_guard_enforces_the_port_mac_list_inbound() {
    let t = 10_000 * MS;
    let g = guard(vec![CLIENT_MAC], Some(t));
    let from = |mac| {
        ether(
            mac,
            0x0800,
            &v4("192.168.2.7", "93.184.216.34", 6, 40000, 443),
        )
    };
    assert_eq!(
        judge_on(&g, "en8", Direction::Inbound, &from(CLIENT_MAC), t),
        Some((Verdict::Allow, GuardReason::Client))
    );
    assert_eq!(
        judge_on(&g, "en8", Direction::Inbound, &from(OTHER_MAC), t),
        Some((Verdict::Drop, GuardReason::ClientMacRefused))
    );
    // A listed MAC of another member does not count for this one.
    let two = GatewayGuard::new();
    two.configure(&GuardConfig {
        members: vec![
            Member {
                name: "en8".into(),
                macs: vec![CLIENT_MAC],
            },
            Member {
                name: "en9".into(),
                macs: vec![OTHER_MAC],
            },
        ],
        ..config(vec![])
    });
    two.renew(t);
    assert_eq!(
        judge_on(&two, "en9", Direction::Inbound, &from(CLIENT_MAC), t),
        Some((Verdict::Drop, GuardReason::ClientMacRefused))
    );
    assert_eq!(
        judge_on(&two, "en9", Direction::Inbound, &from(OTHER_MAC), t),
        Some((Verdict::Allow, GuardReason::Client))
    );
    // Outbound frames carry the Mac's MAC: not judged by the list.
    let reply = ether(
        [0xaa; 6],
        0x0800,
        &v4("93.184.216.34", "192.168.2.7", 6, 443, 40000),
    );
    assert_eq!(
        judge_on(&g, "en8", Direction::Outbound, &reply, t),
        Some((Verdict::Allow, GuardReason::Client))
    );
}

#[test]
fn gateway_guard_torn_view_is_not_admitted() {
    let g = guard(vec![], Some(10 * MS));
    g.version.store(1, Ordering::Release);
    let frame = ether(
        CLIENT_MAC,
        0x0800,
        &v4("192.168.2.7", "93.184.216.34", 6, 40000, 443),
    );
    assert_eq!(
        judge_on(&g, "en8", Direction::Inbound, &frame, 10 * MS),
        Some((Verdict::Drop, GuardReason::NotAdmitted))
    );
}

/// The packet filter judges a configured member by the allowance first:
/// an admitted client passes while the S20b guard is armed, and a member
/// stays guarded while gateway mode is on even when the tunnel gate is
/// Open. Gateway mode off leaves every verdict as before.
#[test]
fn gateway_guard_decides_members_inside_the_leak_guard() {
    use crate::leak_guard::{filter_packet_gated, Counters, Gate, Peer};
    let relay = Peer {
        ip: "203.0.113.9".parse().unwrap(),
        port: 443,
    };
    let counters = Counters::new();
    let client = ether(
        CLIENT_MAC,
        0x0800,
        &v4("192.168.2.7", "93.184.216.34", 6, 40000, 443),
    );
    let now = now_ns();
    let admitted = guard(vec![], Some(now));
    let off = GatewayGuard::new();
    // Armed guard: the client's frame is allowed only with the allowance.
    let armed = Gate::new();
    armed.arm(Some(relay), false);
    let inbound = 1;
    assert_eq!(
        filter_packet_gated(
            &armed,
            &admitted,
            &counters,
            Some(b"en8"),
            inbound,
            &client,
            || 0
        ),
        Verdict::Allow
    );
    assert_eq!(
        filter_packet_gated(
            &armed,
            &off,
            &counters,
            Some(b"en8"),
            inbound,
            &client,
            || 0
        ),
        Verdict::Drop
    );
    // Open gate (tunnel down): an unadmitted member's forwarded traffic is
    // still dropped; without gateway mode it is allowed as before.
    let open = Gate::new();
    let lapsed = guard(vec![], None);
    assert_eq!(
        filter_packet_gated(
            &open,
            &lapsed,
            &counters,
            Some(b"en8"),
            inbound,
            &client,
            || 0
        ),
        Verdict::Drop
    );
    assert_eq!(
        filter_packet_gated(&open, &off, &counters, Some(b"en8"), inbound, &client, || 0),
        Verdict::Allow
    );
    // Other interfaces are untouched by a configured allowance.
    assert_eq!(
        filter_packet_gated(
            &open,
            &lapsed,
            &counters,
            Some(b"en0"),
            inbound,
            &client,
            || 0
        ),
        Verdict::Allow
    );
    assert_eq!(
        filter_packet_gated(
            &armed,
            &admitted,
            &counters,
            Some(b"utun6"),
            inbound,
            &client,
            || 0
        ),
        Verdict::Allow
    );
}
