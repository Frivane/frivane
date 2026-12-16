//! Which flow of the IPv6 TUN capture gives its relay session to a new one.
use super::*;

/// Fifty flows, all opened at `start`: one whose app still sends, one whose
/// relay side still speaks, and 48 silent ones, the first of them oldest.
fn flows(
    start: Instant,
    sessions: &udp_slots::UdpSessions,
) -> HashMap<(IpEndpoint, IpEndpoint), UdpFlow> {
    (1..=50u16)
        .map(|port| {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            std::mem::forget(rx);
            let mut flow = UdpFlow::new(tx, start + Duration::from_millis(port.into()));
            flow._session = Some(sessions.open());
            (key(port), flow)
        })
        .collect()
}

fn key(port: u16) -> (IpEndpoint, IpEndpoint) {
    let at = |last, port| {
        IpEndpoint::new(
            Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last).into(),
            port,
        )
    };
    (at(1, port), at(2, 9000))
}

#[test]
fn a_full_share_closes_the_longest_silent_flow_only() {
    let start = Instant::now();
    let sessions = udp_slots::UdpSessions::default();
    let mut flows = flows(start, &sessions);
    // The other capture of this process holds the rest of the share.
    let other: Vec<_> = (0..30).map(|_| sessions.open()).collect();
    assert!(sessions.full());

    let early = start + Duration::from_secs(5);
    assert!(
        !make_udp_room(&mut flows, &sessions, 512, early),
        "nothing is silent enough"
    );
    assert_eq!(flows.len(), 50);

    for step in 5..60u64 {
        let now = start + Duration::from_secs(step);
        flows.get_mut(&key(1)).unwrap().last_active = now;
        flows[&key(2)].heard.heard(now);
    }
    let late = start + Duration::from_secs(60);
    assert!(make_udp_room(&mut flows, &sessions, 512, late));
    assert_eq!(flows.len(), 49);
    assert!(!flows.contains_key(&key(3)), "the oldest one went");
    assert!(flows.contains_key(&key(1)) && flows.contains_key(&key(2)));
    assert!(!sessions.full(), "its session is free");

    // With room left nothing is closed.
    assert!(make_udp_room(&mut flows, &sessions, 512, late));
    assert_eq!(flows.len(), 49);
    drop(other);
}
