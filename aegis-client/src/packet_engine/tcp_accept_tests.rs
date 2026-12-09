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
