//! Exercise transparent TCP admission with real wire checksums on every host.
use super::*;
use smoltcp::wire::{
    IpProtocol, IpRepr, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket, TcpRepr,
    TcpSeqNumber,
};

fn interface() -> (Interface, Phy, SocketSet<'static>) {
    let mut phy = Phy {
        input: VecDeque::new(),
        output: VecDeque::new(),
        mtu: 1280,
    };
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut phy,
        SmolInstant::from_millis(0),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addresses| {
        addresses.push(IpCidr::new(ANCHOR_V4.into(), 32)).unwrap();
        addresses.push(IpCidr::new(ANCHOR_V6.into(), 128)).unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(ANCHOR_V4)
        .unwrap();
    iface
        .routes_mut()
        .add_default_ipv6_route(ANCHOR_V6)
        .unwrap();
    (iface, phy, SocketSet::new(vec![]))
}

fn syn(source: IpAddress, destination: IpAddress) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: 35001,
        dst_port: 443,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(1000),
        ack_number: None,
        window_len: 65535,
        window_scale: None,
        max_seg_size: Some(1220),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = match (source, destination) {
        (IpAddress::Ipv4(src_addr), IpAddress::Ipv4(dst_addr)) => IpRepr::Ipv4(Ipv4Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        }),
        (IpAddress::Ipv6(src_addr), IpAddress::Ipv6(dst_addr)) => IpRepr::Ipv6(Ipv6Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        }),
        _ => unreachable!(),
    };
    let mut packet = vec![0; ip.buffer_len()];
    let checksum = smoltcp::phy::ChecksumCapabilities::default();
    match ip {
        IpRepr::Ipv4(ip) => ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksum),
        IpRepr::Ipv6(ip) => ip.emit(&mut Ipv6Packet::new_unchecked(&mut packet)),
    }
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut packet[ip.header_len()..]),
        &source,
        &destination,
        &checksum,
    );
    packet
}

#[test]
fn transparent_syn_retains_foreign_destination_after_poll() {
    for (source, destination) in [
        ("198.19.255.1", "198.51.100.80"),
        ("fd00:ae61::1", "2001:db8::80"),
    ] {
        let (source, destination) = (source.parse().unwrap(), destination.parse().unwrap());
        let (mut iface, mut phy, mut sockets) = interface();
        let mut listeners = HashMap::new();
        ensure_tcp_listeners(&mut sockets, &mut listeners, 443, LISTENERS_PER_PORT);
        phy.input.push_back(syn(source, destination));
        iface.poll(SmolInstant::from_millis(1), &mut phy, &mut sockets);
        let accepted: Vec<_> = listeners[&443]
            .iter()
            .map(|&handle| sockets.get::<tcp::Socket>(handle))
            .filter(|socket| socket.state() == tcp::State::SynReceived)
            .collect();
        assert_eq!(
            accepted.len(),
            1,
            "SYN to {destination} must remain accepted"
        );
        assert_eq!(
            accepted[0].local_endpoint(),
            Some(IpEndpoint::new(destination, 443))
        );
        assert_eq!(
            accepted[0].remote_endpoint(),
            Some(IpEndpoint::new(source, 35001))
        );
        assert_eq!(phy.output.len(), 1, "one SYN-ACK must be emitted");
    }
}

#[test]
fn transparent_syn_with_bad_checksum_never_opens_a_socket() {
    for (source, destination, header_len) in [
        ("198.19.255.1", "198.51.100.80", 20),
        ("fd00:ae61::1", "2001:db8::80", 40),
    ] {
        let (mut iface, mut phy, mut sockets) = interface();
        let mut listeners = HashMap::new();
        ensure_tcp_listeners(&mut sockets, &mut listeners, 443, LISTENERS_PER_PORT);
        let mut packet = syn(source.parse().unwrap(), destination.parse().unwrap());
        packet[header_len + 16] ^= 1;
        phy.input.push_back(packet);
        iface.poll(SmolInstant::from_millis(1), &mut phy, &mut sockets);
        for &handle in &listeners[&443] {
            assert_eq!(
                sockets.get::<tcp::Socket>(handle).state(),
                tcp::State::Listen
            );
        }
        assert!(phy.output.is_empty());
    }
}

fn capacity_case(oldest_seconds: u64, expect_eviction: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let _guard = rt.enter();
    let (mut iface, mut phy, mut sockets) = interface();
    let mut listeners = HashMap::new();
    let mut flows = HashMap::new();
    let mut resets = tcp_capacity::Resets::default();
    let mut stats = TunnelStats::default();
    let dns = gateway_dns_tests::dns(false);
    let source = "198.19.255.1".parse().unwrap();
    let mut jobs = Vec::new();
    for i in 1..=3 {
        let dst = format!("198.51.100.{i}").parse().unwrap();
        let room = tcp_socket_budget(2) - flows.len() - tcp_flows_pending(&listeners);
        ensure_tcp_listeners(&mut sockets, &mut listeners, 443, room);
        phy.input.push_back(syn(source, dst));
        iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
        let reply = phy.output.pop_front().unwrap();
        let seq = TcpPacket::new_checked(&reply[20..]).unwrap().seq_number();
        promote_tcp_flows(
            &mut sockets,
            &mut listeners,
            &mut flows,
            &mut resets,
            &mut HashMap::new(),
            &rt,
            &Arc::new(RelaySettings::default()),
            2,
            &mut stats,
            &dns,
        );
        if i == 3 {
            break;
        }
        let mut ack = syn(source, dst);
        let mut tcp = TcpPacket::new_unchecked(&mut ack[20..]);
        tcp.set_syn(false);
        tcp.set_ack(true);
        tcp.set_seq_number(TcpSeqNumber(1001));
        tcp.set_ack_number(seq + 1);
        tcp.fill_checksum(&source, &dst);
        phy.input.push_back(ack);
        iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
        let flow = flows.values().find(|f| f.local.addr == dst).unwrap();
        assert_eq!(
            sockets.get::<tcp::Socket>(flow.handle).state(),
            tcp::State::Established
        );
        jobs.push(flow.relay.clone());
        let delta = if i == 1 { 1 } else { oldest_seconds - 1 };
        rt.block_on(tokio::time::advance(Duration::from_secs(delta)));
    }
    assert_eq!(flows.len(), 2);
    assert_eq!(stats.tcp_flows_opened, if expect_eviction { 3 } else { 2 });
    let victim = if expect_eviction {
        "198.51.100.1"
    } else {
        "198.51.100.3"
    };
    assert!(flows.values().all(|f| f.local.addr.to_string() != victim));
    verify_reset(&mut iface, &mut phy, &mut sockets, &mut resets, victim);
    rt.block_on(tokio::task::yield_now());
    assert_eq!(jobs[0].is_finished(), expect_eviction);
    assert!(!jobs[1].is_finished());
}

fn verify_reset(
    iface: &mut Interface,
    phy: &mut Phy,
    sockets: &mut SocketSet,
    resets: &mut tcp_capacity::Resets,
    victim: &str,
) {
    resets.reap(sockets);
    assert_eq!(resets.len(), 1);
    assert_eq!(sockets.iter().count(), tcp_socket_budget(2));
    flush_egress(iface, phy, sockets);
    let packet = phy.output.pop_front().unwrap();
    let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
    assert_eq!(ip.src_addr().to_string(), victim);
    assert!(TcpPacket::new_checked(ip.payload()).unwrap().rst());
    resets.reap(sockets);
    assert_eq!(resets.len(), 0);
    assert_eq!(sockets.iter().count(), tcp_socket_budget(2) - 1);
}

#[test]
fn full_table_resets_oldest_established_flow_and_admits_syn() {
    capacity_case(302, true);
}

#[test]
fn full_table_resets_new_syn_through_idle_floor() {
    capacity_case(299, false);
    capacity_case(300, false);
}
