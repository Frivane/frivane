//! Packet-level enforcement for flows authorized before protection.
//!
//! ALE layers do not classify every packet of a flow they authorized before
//! protection was armed (a closing TCP connection, for one).
//! `OUTBOUND_TRANSPORT` and `OUTBOUND_IPPACKET` classify packets, so their
//! persistent blocks also cut such a connection. The plan
//! ([`crate::windows_tunnel_filter_plan`]) explains why both layers block.
//!
//! Neither layer has `FWPM_CONDITION_ALE_APP_ID`. The relay exception is
//! pinned by remote address, remote port and protocol at the transport layer
//! and by remote address alone at the IP packet layer (which has no protocol
//! or port conditions). Which executable may open such a flow is still
//! decided at `ALE_AUTH_CONNECT`; these layers only refuse to carry anything
//! else. Conditions used here are those Microsoft lists for the two layers:
//! `FLAGS`, `IP_REMOTE_ADDRESS`, `IP_LOCAL_INTERFACE` (live permit) and, at
//! the transport layer only, `IP_PROTOCOL`, `IP_LOCAL_PORT`, `IP_REMOTE_PORT`.
use super::{condition, guid, io, plan, u16_condition, u8_condition, Layer, Permit, GUID};
use crate::windows_tunnel_filter_plan::{NeighborMatch, RelayPin};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

/// `add(layer, permit, weight, conditions)` adds one persistent filter.
pub(super) type Add<'a> =
    dyn FnMut(GUID, bool, u8, Vec<FWPM_FILTER_CONDITION0>) -> io::Result<()> + 'a;

/// `FLAGS` has `FWP_CONDITION_FLAG_IS_LOOPBACK` set. Microsoft lists the flag
/// for the ALE connect/accept, transport and IP packet layers.
pub(super) fn loopback_flag() -> FWPM_FILTER_CONDITION0 {
    let mut loopback = condition(
        FWPM_CONDITION_FLAGS,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 {
            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
        },
    );
    loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
    loopback
}

/// `IP_REMOTE_ADDRESS == ip`. An IPv6 value points into `storage`, which must
/// stay in place until the filter has been added.
pub(super) fn remote_address(ip: IpAddr, storage: &mut FWP_BYTE_ARRAY16) -> FWPM_FILTER_CONDITION0 {
    match ip {
        IpAddr::V4(ip) => condition(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: u32::from(ip),
            },
        ),
        IpAddr::V6(ip) => {
            storage.byteArray16 = ip.octets();
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteArray16: storage,
                },
            )
        }
    }
}

/// `IP_REMOTE_ADDRESS` inside the IPv6 prefix `first:second::/bits`. The
/// value points into `storage`, which must stay in place until the add.
pub(super) fn remote_v6_prefix(
    first: u8,
    second: u8,
    bits: u8,
    storage: &mut FWP_V6_ADDR_AND_MASK,
) -> FWPM_FILTER_CONDITION0 {
    storage.addr = [0; 16];
    storage.addr[0] = first;
    storage.addr[1] = second;
    storage.prefixLength = bits;
    condition(
        FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWP_V6_ADDR_MASK,
        FWP_CONDITION_VALUE0_0 {
            v6AddrMask: storage,
        },
    )
}

/// The TEST-NET canary (192.0.2.123 or 2001:db8::123). Isolated validation
/// narrows every block that cannot carry the test executable's identity to
/// this destination, so it never cuts the test machine's own network.
pub(super) fn canary(v6: bool, storage: &mut FWP_BYTE_ARRAY16) -> FWPM_FILTER_CONDITION0 {
    let ip = if v6 {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x123))
    } else {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 123))
    };
    remote_address(ip, storage)
}

/// Persistent permits and blocks at the plan's packet-level layers. Relay
/// endpoints were validated by the caller. `isolated` omits the DHCP
/// exception (as the ALE layers do) and narrows each block to the canary.
pub(super) fn persistent(
    relays: &[SocketAddr],
    isolated: bool,
    add: &mut Add<'_>,
) -> io::Result<()> {
    for planned in Layer::ALL
        .into_iter()
        .filter(|layer| layer.is_packet_level())
    {
        let layer = guid(planned);
        for permit in plan::persistent_permits(planned) {
            match permit {
                Permit::Loopback => add(layer, true, permit.weight(), vec![loopback_flag()])?,
                Permit::RelayEndpoint => relay(planned, relays, add)?,
                Permit::Dhcp if isolated => {}
                Permit::Dhcp => dhcp(planned, add)?,
                Permit::NeighborDiscovery => neighbor_discovery(planned, add)?,
            }
        }
        if plan::blocks(planned) {
            let mut canary_bytes = FWP_BYTE_ARRAY16::default();
            let mut restricted = vec![];
            if isolated && plan::block_is_canary_when_isolated(planned) {
                restricted.push(canary(planned.v6, &mut canary_bytes));
            }
            add(layer, false, plan::BLOCK_WEIGHT, restricted)?;
        }
    }
    Ok(())
}

/// The pinned relay or control endpoints of this family. Without APP_ID the
/// address, port and protocol pin remains the only narrowing below ALE.
fn relay(planned: Layer, relays: &[SocketAddr], add: &mut Add<'_>) -> io::Result<()> {
    let (layer, weight) = (guid(planned), Permit::RelayEndpoint.weight());
    let mut addresses: Vec<IpAddr> = vec![];
    for relay in relays.iter().filter(|relay| relay.is_ipv6() == planned.v6) {
        let mut v6_bytes = FWP_BYTE_ARRAY16::default();
        let remote = remote_address(relay.ip(), &mut v6_bytes);
        match plan::relay_pin(planned) {
            Some(RelayPin::AddressPortProtocol) => {
                for protocol in [6, 17] {
                    add(
                        layer,
                        true,
                        weight,
                        vec![
                            remote,
                            u16_condition(FWPM_CONDITION_IP_REMOTE_PORT, relay.port()),
                            u8_condition(FWPM_CONDITION_IP_PROTOCOL, protocol),
                        ],
                    )?;
                }
            }
            Some(RelayPin::Address) => {
                // Several endpoints may share one address; one permit is enough.
                if !addresses.contains(&relay.ip()) {
                    addresses.push(relay.ip());
                    add(layer, true, weight, vec![remote])?;
                }
            }
            // The executable-pinned form exists only at ALE layers.
            Some(RelayPin::AppAddressPortProtocol) | None => {
                return Err(io::ErrorKind::InvalidInput.into())
            }
        }
    }
    Ok(())
}

/// DHCPv4 68->67 or DHCPv6 546->547 at the transport layer. The IPv4 packet
/// layer has no ports: it permits the limited broadcast that DISCOVER,
/// REQUEST and REBIND use. A unicast RENEW to the server cannot be told apart
/// from other traffic there and stays blocked; the client then renews with a
/// broadcast REBIND at T2. DHCPv6 (ff02::1:2) passes the IPv6 packet layer
/// through the link-scope multicast permit.
fn dhcp(planned: Layer, add: &mut Add<'_>) -> io::Result<()> {
    let (layer, weight) = (guid(planned), Permit::Dhcp.weight());
    if planned.carries_ports() {
        let (client, server) = if planned.v6 { (546, 547) } else { (68, 67) };
        add(
            layer,
            true,
            weight,
            vec![
                u8_condition(FWPM_CONDITION_IP_PROTOCOL, 17),
                u16_condition(FWPM_CONDITION_IP_LOCAL_PORT, client),
                u16_condition(FWPM_CONDITION_IP_REMOTE_PORT, server),
            ],
        )
    } else if !planned.v6 {
        let mut unused = FWP_BYTE_ARRAY16::default();
        let broadcast = remote_address(IpAddr::V4(Ipv4Addr::BROADCAST), &mut unused);
        add(layer, true, weight, vec![broadcast])
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
}

/// Neighbour discovery at a packet-level layer, as the plan lists it.
fn neighbor_discovery(planned: Layer, add: &mut Add<'_>) -> io::Result<()> {
    if !planned.v6 || !planned.outbound() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for matched in plan::neighbor_matches(planned) {
        let mut mask = FWP_V6_ADDR_AND_MASK::default();
        let conditions = neighbor_conditions(*matched, planned.carries_ports(), &mut mask);
        add(
            guid(planned),
            true,
            Permit::NeighborDiscovery.weight(),
            conditions,
        )?;
    }
    Ok(())
}

/// Conditions of one neighbour-discovery match. `ports`: the layer carries
/// `IP_PROTOCOL` (ALE and transport layers), so ICMPv6 is required too.
pub(super) fn neighbor_conditions(
    matched: NeighborMatch,
    ports: bool,
    storage: &mut FWP_V6_ADDR_AND_MASK,
) -> Vec<FWPM_FILTER_CONDITION0> {
    let mut conditions = vec![];
    if ports {
        conditions.push(u8_condition(FWPM_CONDITION_IP_PROTOCOL, 58));
    }
    match matched {
        NeighborMatch::RemotePrefix {
            first,
            second,
            bits,
        } => conditions.push(remote_v6_prefix(first, second, bits, storage)),
        // `FWPM_CONDITION_ICMP_TYPE` is `IP_LOCAL_PORT` (fwpmu.h).
        NeighborMatch::IcmpType(icmp_type) => conditions.push(u16_condition(
            FWPM_CONDITION_IP_LOCAL_PORT,
            icmp_type.into(),
        )),
    }
    conditions
}

#[cfg(test)]
mod tests {
    use super::super::{guid, layer_of, same};
    use crate::windows_tunnel_filter_plan::Layer;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

    /// The plan's layer list is what install, enumeration and removal use.
    #[test]
    fn every_planned_layer_maps_to_a_distinct_wfp_layer() {
        for layer in Layer::ALL {
            assert_eq!(layer_of(&guid(layer)), Some(layer), "{}", layer.name());
        }
        for (key, name) in [
            (
                FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                "FWPM_LAYER_OUTBOUND_TRANSPORT_V4",
            ),
            (
                FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
                "FWPM_LAYER_OUTBOUND_TRANSPORT_V6",
            ),
            (
                FWPM_LAYER_OUTBOUND_IPPACKET_V4,
                "FWPM_LAYER_OUTBOUND_IPPACKET_V4",
            ),
            (
                FWPM_LAYER_OUTBOUND_IPPACKET_V6,
                "FWPM_LAYER_OUTBOUND_IPPACKET_V6",
            ),
            (
                FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
                "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6",
            ),
            (
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
            ),
        ] {
            assert_eq!(layer_of(&key).map(Layer::name), Some(name));
        }
        assert!(layer_of(&FWPM_LAYER_INBOUND_TRANSPORT_V4).is_none());
        assert!(!same(
            &FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            &FWPM_LAYER_OUTBOUND_TRANSPORT_V6
        ));
    }
}
