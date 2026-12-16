//! Portable plan of the Windows kill-switch WFP filters.
//!
//! `windows_tunnel::firewall` (Windows only) builds its filters from this
//! table: the layers it installs, enumerates and deletes, the permits each
//! layer carries, which layers block, and where the live tunnel interface is
//! permitted. The table uses no `windows-sys`, so the coverage invariants in
//! the tests below run on every platform. The Windows code maps each
//! [`Layer`] to its `FWPM_LAYER_*` GUID with one exhaustive match.
//!
//! # Why packet-level layers
//!
//! The ALE layers authorize a flow when it is established and reauthorize it
//! only on particular events while its ALE state exists. A packet a TCP
//! connection sends while closing, opened before protection, is not
//! classified there again. A test window caught exactly that: after connect,
//! the guest answered a retransmitted FIN of a connection opened before
//! protection with an ACK sent straight to the network. Policy: once
//! protection is on, no packet of a pre-existing flow may leave outside the
//! tunnel, loopback or a pinned exception.
//!
//! `OUTBOUND_TRANSPORT` classifies each sent TCP segment (handshake, data,
//! stack RST) and each datagram (Microsoft, "TCP Packet Flows" and "UDP
//! Packet Flows"), whether or not the flow was authorized earlier. It carries
//! the protocol and ports, so its permits keep the exact relay, DHCP and
//! neighbour-discovery pins of the ALE layers (no application identity: that
//! condition exists only at ALE layers).
//!
//! `OUTBOUND_IPPACKET` blocks as well. The same Microsoft page states that TCP
//! connection termination "is not indicated at any WFP layer" and lists the
//! transport layer only for handshake, data and stack RST segments; it does
//! not promise that a FIN, or an ACK sent from a TIME_WAIT connection, reaches
//! the transport layer. The leaked packet was such an ACK. Every locally sent
//! IP datagram reaches `OUTBOUND_IPPACKET`, so it is the backstop. Its permits
//! can only match addresses (no protocol or ports at that layer): a relay
//! address, the IPv4 limited broadcast for DHCP, IPv6 link-local and
//! link-scope multicast destinations (neighbour discovery, MLD, DHCPv6 to
//! ff02::1:2). The transport layer keeps those exceptions narrow for every
//! segment it sees; a packet must pass both layers. Cost: a unicast DHCPv4
//! RENEW is blocked at the IP packet layer, so the lease is renewed by the
//! broadcast REBIND at T2.
//!
//! Inbound packet layers are not blocked. The guarantee is about packets that
//! leave; any answer to an inbound packet (ACK, RST, ICMP error) is itself an
//! outbound packet and meets the outbound blocks above or `OUTBOUND_ICMP_ERROR`.
//! New inbound flows stay refused at `ALE_AUTH_RECV_ACCEPT`. Forwarded
//! traffic (`IPFORWARD` layers) is outside this policy, as before.

use std::net::Ipv6Addr;

/// Where in the Windows stack a filter layer sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// `ALE_AUTH_CONNECT`: authorizes an outbound flow.
    AleAuthConnect,
    /// `ALE_AUTH_RECV_ACCEPT`: authorizes an inbound flow.
    AleAuthRecvAccept,
    /// `OUTBOUND_TRANSPORT`: every sent transport segment or datagram.
    OutboundTransport,
    /// `OUTBOUND_IPPACKET`: every locally sent IP datagram.
    OutboundIpPacket,
    /// `OUTBOUND_ICMP_ERROR`: ICMP errors formed by the stack itself.
    OutboundIcmpError,
}

/// One WFP filter layer: a stage in one IP family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Layer {
    pub stage: Stage,
    pub v6: bool,
}

impl Layer {
    pub const fn new(stage: Stage, v6: bool) -> Self {
        Self { stage, v6 }
    }

    /// Every layer that carries persistent or live AEGIS filters. Install,
    /// inspection, disconnect and removal all walk this list.
    pub const ALL: [Layer; 10] = [
        Layer::new(Stage::AleAuthConnect, false),
        Layer::new(Stage::AleAuthConnect, true),
        Layer::new(Stage::AleAuthRecvAccept, false),
        Layer::new(Stage::AleAuthRecvAccept, true),
        Layer::new(Stage::OutboundTransport, false),
        Layer::new(Stage::OutboundTransport, true),
        Layer::new(Stage::OutboundIpPacket, false),
        Layer::new(Stage::OutboundIpPacket, true),
        Layer::new(Stage::OutboundIcmpError, false),
        Layer::new(Stage::OutboundIcmpError, true),
    ];

    /// Layers every Windows build with the system tunnel has known, from the
    /// first one (ALE connect and the IP packet backstop). A version switch
    /// that hands protection to a version which may be older keeps only
    /// these. An older build does not enumerate filters on a layer it does
    /// not know, so it could neither replace its sublayer (FWP_E_IN_USE) nor
    /// lift the block on disconnect or uninstall. The receiving version adds
    /// the rest of its own plan when it starts. Both families keep their
    /// outbound packet block, so nothing leaves outside the pinned exceptions
    /// in between.
    pub const HANDOVER: [Layer; 4] = [
        Layer::new(Stage::AleAuthConnect, false),
        Layer::new(Stage::AleAuthConnect, true),
        Layer::new(Stage::OutboundIpPacket, false),
        Layer::new(Stage::OutboundIpPacket, true),
    ];

    /// Layers of the BOOTTIME filters (loopback permit and block) that hold
    /// before the Base Filtering Engine rehydrates persistent policy.
    pub const BOOT: [Layer; 2] = [
        Layer::new(Stage::OutboundIpPacket, false),
        Layer::new(Stage::OutboundIpPacket, true),
    ];

    /// The Windows SDK name of the layer GUID.
    pub fn name(self) -> &'static str {
        match (self.stage, self.v6) {
            (Stage::AleAuthConnect, false) => "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            (Stage::AleAuthConnect, true) => "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            (Stage::AleAuthRecvAccept, false) => "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
            (Stage::AleAuthRecvAccept, true) => "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
            (Stage::OutboundTransport, false) => "FWPM_LAYER_OUTBOUND_TRANSPORT_V4",
            (Stage::OutboundTransport, true) => "FWPM_LAYER_OUTBOUND_TRANSPORT_V6",
            (Stage::OutboundIpPacket, false) => "FWPM_LAYER_OUTBOUND_IPPACKET_V4",
            (Stage::OutboundIpPacket, true) => "FWPM_LAYER_OUTBOUND_IPPACKET_V6",
            (Stage::OutboundIcmpError, false) => "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4",
            (Stage::OutboundIcmpError, true) => "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6",
        }
    }

    pub fn outbound(self) -> bool {
        self.stage != Stage::AleAuthRecvAccept
    }

    pub fn is_ale(self) -> bool {
        matches!(self.stage, Stage::AleAuthConnect | Stage::AleAuthRecvAccept)
    }

    /// The layer classifies each packet, including packets of flows that an
    /// ALE layer authorized before protection was installed.
    pub fn is_packet_level(self) -> bool {
        matches!(
            self.stage,
            Stage::OutboundTransport | Stage::OutboundIpPacket
        )
    }

    /// `FWPM_CONDITION_ALE_APP_ID` exists only at ALE layers. Elsewhere a
    /// filter cannot be narrowed to one executable.
    pub fn carries_app_id(self) -> bool {
        self.is_ale()
    }

    /// `IP_PROTOCOL` and the port conditions exist at this layer.
    pub fn carries_ports(self) -> bool {
        self.is_ale() || self.stage == Stage::OutboundTransport
    }
}

/// A persistent exception below the tunnel permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permit {
    /// Loopback traffic (condition flag, or the loopback remote address at
    /// the ICMP error layers).
    Loopback,
    /// The pinned relay or control endpoints; see [`relay_pin`].
    RelayEndpoint,
    /// DHCPv4 68->67 and DHCPv6 546->547. Address-only layers match the IPv4
    /// limited broadcast instead.
    Dhcp,
    /// ICMPv6 to link-local and link-scope multicast destinations (and from
    /// an unspecified source on inbound), and neighbour solicitations and
    /// advertisements with any address where the ICMP type is visible; see
    /// [`neighbor_matches`]. Address-only layers match the prefixes alone.
    NeighborDiscovery,
}

impl Permit {
    pub const fn weight(self) -> u8 {
        match self {
            Permit::Loopback => 15,
            Permit::RelayEndpoint => 13,
            Permit::Dhcp | Permit::NeighborDiscovery => 12,
        }
    }
}

/// Weight of the live tunnel-interface permit (dynamic WFP session).
pub const TUNNEL_WEIGHT: u8 = 14;
/// Weight of every block.
pub const BLOCK_WEIGHT: u8 = 1;

/// How narrowly a relay exception is pinned at a layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayPin {
    /// The relay executable, remote address, remote port and protocol.
    AppAddressPortProtocol,
    /// Remote address, remote port and protocol: no executable identity
    /// exists below ALE, so any local process may use the pinned tuple.
    AddressPortProtocol,
    /// Remote address only: the IP packet layer has no protocol or ports.
    /// The transport layer still pins port and protocol.
    Address,
}

/// How the live tunnel adapter is matched by its interface LUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelMatch {
    /// `IP_NEXTHOP_INTERFACE`.
    NextHopInterface,
    /// `IP_ARRIVAL_INTERFACE`, only when ALE reauthorizes an outbound flow on
    /// an inbound packet (next hop is then empty).
    ArrivalInterfaceOnReauthorize,
    /// `IP_LOCAL_INTERFACE`: the interface of the local address.
    LocalInterface,
}

/// Persistent permits of one layer, in install order.
pub fn persistent_permits(layer: Layer) -> &'static [Permit] {
    use Permit::*;
    match (layer.stage, layer.v6) {
        (Stage::AleAuthConnect | Stage::OutboundTransport, false) => {
            &[Loopback, RelayEndpoint, Dhcp]
        }
        (Stage::AleAuthConnect | Stage::OutboundTransport, true) => {
            &[Loopback, RelayEndpoint, Dhcp, NeighborDiscovery]
        }
        (Stage::AleAuthRecvAccept, false) => &[Loopback, Dhcp],
        (Stage::AleAuthRecvAccept, true) => &[Loopback, Dhcp, NeighborDiscovery],
        (Stage::OutboundIpPacket, false) => &[Loopback, RelayEndpoint, Dhcp],
        // DHCPv6 goes to ff02::1:2, inside the link-scope multicast prefix.
        (Stage::OutboundIpPacket, true) => &[Loopback, RelayEndpoint, NeighborDiscovery],
        (Stage::OutboundIcmpError, _) => &[Loopback],
    }
}

/// Every planned layer ends in a persistent block.
pub fn blocks(layer: Layer) -> bool {
    Layer::ALL.contains(&layer)
}

/// Isolated validation scopes filters to the test executable. A layer
/// without application identity cannot be scoped that way, so its block is
/// narrowed to the TEST-NET canary instead of the whole test machine.
pub fn block_is_canary_when_isolated(layer: Layer) -> bool {
    !layer.carries_app_id()
}

/// Relay exception granularity at a layer, if it has one.
pub fn relay_pin(layer: Layer) -> Option<RelayPin> {
    if !persistent_permits(layer).contains(&Permit::RelayEndpoint) {
        None
    } else if layer.carries_app_id() {
        Some(RelayPin::AppAddressPortProtocol)
    } else if layer.carries_ports() {
        Some(RelayPin::AddressPortProtocol)
    } else {
        Some(RelayPin::Address)
    }
}

/// Live tunnel-interface permits of one layer.
pub fn tunnel_permits(layer: Layer) -> &'static [TunnelMatch] {
    use TunnelMatch::*;
    match layer.stage {
        Stage::AleAuthConnect => &[NextHopInterface, ArrivalInterfaceOnReauthorize],
        Stage::AleAuthRecvAccept
        | Stage::OutboundTransport
        | Stage::OutboundIpPacket
        | Stage::OutboundIcmpError => &[LocalInterface],
    }
}

/// One way the neighbour-discovery permit of a layer matches ICMPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighborMatch {
    /// Remote address inside `first:second::/bits`. Layers that carry ports
    /// also require ICMPv6 (protocol 58); the IP packet layer matches the
    /// address alone.
    RemotePrefix { first: u8, second: u8, bits: u8 },
    /// ICMPv6 of this type with any remote address. WFP carries the ICMP
    /// type in `IP_LOCAL_PORT`, so only layers with ports have it.
    IcmpType(u8),
}

const LINK_LOCAL: NeighborMatch = NeighborMatch::RemotePrefix {
    first: 0xfe,
    second: 0x80,
    bits: 10,
};
const LINK_MULTICAST: NeighborMatch = NeighborMatch::RemotePrefix {
    first: 0xff,
    second: 0x02,
    bits: 16,
};
const UNSPECIFIED: NeighborMatch = NeighborMatch::RemotePrefix {
    first: 0,
    second: 0,
    bits: 128,
};
// A neighbour may solicit and advertise from any of its addresses
// (RFC 4861 7.2.2, 7.2.4). Router messages and redirects stay link-local.
const SOLICITATION: NeighborMatch = NeighborMatch::IcmpType(135);
const ADVERTISEMENT: NeighborMatch = NeighborMatch::IcmpType(136);

/// Neighbour-discovery matches of one layer, in install order: one filter
/// each. Inbound DAD has an unspecified source. Multicast ff02::/16 is an
/// outbound destination, never an inbound remote peer address.
pub fn neighbor_matches(layer: Layer) -> &'static [NeighborMatch] {
    if !persistent_permits(layer).contains(&Permit::NeighborDiscovery) {
        &[]
    } else if !layer.carries_ports() {
        // The IP packet layer cannot see the type. There the relay address
        // itself is admitted by its own pin; other neighbours' global
        // addresses get no NDP answer while protection is on.
        &[LINK_LOCAL, LINK_MULTICAST]
    } else if layer.outbound() {
        &[LINK_LOCAL, LINK_MULTICAST, SOLICITATION, ADVERTISEMENT]
    } else {
        &[LINK_LOCAL, UNSPECIFIED, SOLICITATION, ADVERTISEMENT]
    }
}

/// Whether the neighbour-discovery permit of `layer` admits ICMPv6 of
/// `icmp_type` exchanged with `remote`.
pub fn neighbor_discovery_admits(layer: Layer, remote: Ipv6Addr, icmp_type: u8) -> bool {
    neighbor_matches(layer)
        .iter()
        .any(|matched| match *matched {
            NeighborMatch::RemotePrefix {
                first,
                second,
                bits,
            } => {
                let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                let prefix =
                    u128::from_be_bytes([first, second, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                u128::from(remote) & mask == prefix & mask
            }
            NeighborMatch::IcmpType(admitted) => admitted == icmp_type,
        })
}

/// Persistent blocks a complete installation holds.
pub fn persistent_block_count() -> usize {
    Layer::ALL
        .into_iter()
        .filter(|layer| blocks(*layer))
        .count()
}

/// BOOTTIME blocks a complete installation holds.
pub fn boot_block_count() -> usize {
    Layer::BOOT.len()
}

/// Dynamic tunnel-interface permits while a tunnel is live.
pub fn live_interface_permit_count() -> usize {
    Layer::ALL
        .into_iter()
        .map(|layer| tunnel_permits(layer).len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Layers each earlier Windows build enumerates, installs and removes.
    /// A build lists only the layers it knows.
    const EARLIER_BUILDS: [(&str, &[Layer]); 3] = [
        (
            "ea0b3997a (13.09): first system tunnel",
            &[
                Layer::new(Stage::AleAuthConnect, false),
                Layer::new(Stage::AleAuthConnect, true),
                Layer::new(Stage::OutboundIpPacket, false),
                Layer::new(Stage::OutboundIpPacket, true),
            ],
        ),
        (
            "21cbe018e (28.10): inbound ALE flows",
            &[
                Layer::new(Stage::AleAuthConnect, false),
                Layer::new(Stage::AleAuthConnect, true),
                Layer::new(Stage::AleAuthRecvAccept, false),
                Layer::new(Stage::AleAuthRecvAccept, true),
                Layer::new(Stage::OutboundIpPacket, false),
                Layer::new(Stage::OutboundIpPacket, true),
            ],
        ),
        (
            "12.12, before 6e4f2c525: stack ICMP errors, no transport layer",
            &[
                Layer::new(Stage::AleAuthConnect, false),
                Layer::new(Stage::AleAuthConnect, true),
                Layer::new(Stage::AleAuthRecvAccept, false),
                Layer::new(Stage::AleAuthRecvAccept, true),
                Layer::new(Stage::OutboundIpPacket, false),
                Layer::new(Stage::OutboundIpPacket, true),
                Layer::new(Stage::OutboundIcmpError, false),
                Layer::new(Stage::OutboundIcmpError, true),
            ],
        ),
    ];

    #[test]
    fn a_rollback_hands_over_only_layers_every_earlier_build_knows() {
        for (build, known) in EARLIER_BUILDS {
            for layer in Layer::HANDOVER {
                assert!(
                    known.contains(&layer),
                    "{build} cannot see {}",
                    layer.name()
                );
            }
        }
        for layer in Layer::HANDOVER {
            assert!(
                Layer::ALL.contains(&layer) && blocks(layer),
                "{}",
                layer.name()
            );
        }
        for layer in Layer::BOOT {
            assert!(Layer::HANDOVER.contains(&layer), "{}", layer.name());
        }
        // Handed-over protection still blocks every sent packet in both families.
        for v6 in [false, true] {
            assert!(Layer::HANDOVER.contains(&Layer::new(Stage::OutboundIpPacket, v6)));
        }
    }

    #[test]
    fn this_build_removes_every_layer_an_earlier_build_installed() {
        for (build, known) in EARLIER_BUILDS {
            for layer in known {
                assert!(
                    Layer::ALL.contains(layer),
                    "{build}: {} is left behind",
                    layer.name()
                );
            }
        }
    }

    fn blocking() -> impl Iterator<Item = Layer> {
        Layer::ALL.into_iter().filter(|layer| blocks(*layer))
    }

    #[test]
    fn every_outbound_packet_and_transport_layer_blocks_in_both_families() {
        for stage in [Stage::OutboundTransport, Stage::OutboundIpPacket] {
            for v6 in [false, true] {
                let layer = Layer::new(stage, v6);
                assert!(Layer::ALL.contains(&layer), "{}", layer.name());
                assert!(blocks(layer), "{}", layer.name());
                assert!(layer.is_packet_level() && layer.outbound());
            }
        }
        let packet_level: Vec<_> = Layer::ALL
            .into_iter()
            .filter(|layer| layer.is_packet_level())
            .collect();
        assert_eq!(packet_level.len(), 4);
    }

    #[test]
    fn every_block_layer_permits_the_tunnel_and_loopback() {
        for layer in blocking() {
            assert!(!tunnel_permits(layer).is_empty(), "{}", layer.name());
            assert!(
                persistent_permits(layer).contains(&Permit::Loopback),
                "{}",
                layer.name()
            );
        }
    }

    #[test]
    fn packet_level_tunnel_permit_uses_the_local_interface() {
        for layer in Layer::ALL.into_iter().filter(|l| l.is_packet_level()) {
            assert_eq!(tunnel_permits(layer), &[TunnelMatch::LocalInterface]);
        }
    }

    #[test]
    fn relay_pins_keep_port_and_protocol_at_the_transport_layer() {
        for v6 in [false, true] {
            assert_eq!(
                relay_pin(Layer::new(Stage::OutboundTransport, v6)),
                Some(RelayPin::AddressPortProtocol)
            );
            assert_eq!(
                relay_pin(Layer::new(Stage::AleAuthConnect, v6)),
                Some(RelayPin::AppAddressPortProtocol)
            );
            assert_eq!(
                relay_pin(Layer::new(Stage::OutboundIpPacket, v6)),
                Some(RelayPin::Address)
            );
            assert_eq!(relay_pin(Layer::new(Stage::AleAuthRecvAccept, v6)), None);
            assert_eq!(relay_pin(Layer::new(Stage::OutboundIcmpError, v6)), None);
        }
    }

    #[test]
    fn every_outbound_exception_of_ale_exists_at_the_transport_layer() {
        for v6 in [false, true] {
            let transport = persistent_permits(Layer::new(Stage::OutboundTransport, v6));
            for permit in persistent_permits(Layer::new(Stage::AleAuthConnect, v6)) {
                assert!(transport.contains(permit), "{permit:?}");
            }
        }
    }

    #[test]
    fn only_ale_layers_carry_application_identity() {
        for layer in Layer::ALL {
            assert_eq!(layer.carries_app_id(), layer.is_ale(), "{}", layer.name());
            assert_eq!(
                block_is_canary_when_isolated(layer),
                !layer.is_ale(),
                "{}",
                layer.name()
            );
        }
        assert!(Layer::BOOT
            .into_iter()
            .all(|layer| !layer.carries_app_id() && Layer::ALL.contains(&layer)));
    }

    #[test]
    fn layer_names_match_family_and_are_unique() {
        let mut names: Vec<_> = Layer::ALL.into_iter().map(Layer::name).collect();
        for layer in Layer::ALL {
            let name = layer.name();
            assert!(name.starts_with("FWPM_LAYER_"));
            assert!(name.ends_with(if layer.v6 { "_V6" } else { "_V4" }));
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Layer::ALL.len());
    }

    #[test]
    fn weights_order_loopback_tunnel_relay_exceptions_block() {
        assert!(Permit::Loopback.weight() > TUNNEL_WEIGHT);
        assert!(TUNNEL_WEIGHT > Permit::RelayEndpoint.weight());
        assert!(Permit::RelayEndpoint.weight() > Permit::Dhcp.weight());
        assert_eq!(Permit::Dhcp.weight(), Permit::NeighborDiscovery.weight());
        assert!(Permit::NeighborDiscovery.weight() > BLOCK_WEIGHT);
    }

    /// A self-hosted server on the client's own IPv6 LAN is an on-link
    /// neighbour. It may solicit and advertise from its global address
    /// (RFC 4861 7.2.2, 7.2.4; macOS does for reachability probes). Physical
    /// PC, 15.12 (hw-own2): protection dropped those NS/NA and the relay was
    /// lost about 15 s after connect. The IP packet layer already admits the
    /// relay address itself ([`RelayPin::Address`]).
    #[test]
    fn an_on_link_neighbour_with_a_global_address_stays_resolvable() {
        let server: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        for stage in [
            Stage::AleAuthConnect,
            Stage::AleAuthRecvAccept,
            Stage::OutboundTransport,
        ] {
            let layer = Layer::new(stage, true);
            for icmp_type in [135, 136] {
                assert!(
                    neighbor_discovery_admits(layer, server, icmp_type),
                    "{} type {icmp_type}",
                    layer.name()
                );
            }
        }
    }

    /// Router solicitations and advertisements and redirects come from
    /// link-local addresses only (RFC 4861 6.1, 8.1); echo and other ICMPv6
    /// to a global peer is ordinary traffic and stays blocked.
    #[test]
    fn a_global_peer_gets_no_other_icmpv6_through_the_neighbour_permit() {
        let peer: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
        for layer in Layer::ALL.into_iter().filter(|layer| layer.v6) {
            for icmp_type in [1, 128, 129, 133, 134, 137, 143] {
                assert!(
                    !neighbor_discovery_admits(layer, peer, icmp_type),
                    "{} type {icmp_type}",
                    layer.name()
                );
            }
            let permitted = persistent_permits(layer).contains(&Permit::NeighborDiscovery);
            assert_eq!(
                neighbor_discovery_admits(layer, link_local, 135),
                permitted,
                "{}",
                layer.name()
            );
        }
    }

    /// WFP carries the ICMP type only where it carries ports; elsewhere a
    /// type match would be built without its type and admit every address.
    #[test]
    fn icmp_type_matches_only_where_the_layer_carries_ports() {
        for layer in Layer::ALL {
            for matched in neighbor_matches(layer) {
                if let NeighborMatch::IcmpType(_) = matched {
                    assert!(layer.carries_ports(), "{}", layer.name());
                }
            }
        }
    }

    /// Diagnostics and post-reboot verification compare live WFP inventory
    /// with these numbers; a change here must be deliberate.
    #[test]
    fn inventory_counts() {
        assert_eq!(persistent_block_count(), 10);
        assert_eq!(boot_block_count(), 2);
        assert_eq!(live_interface_permit_count(), 12);
    }
}
