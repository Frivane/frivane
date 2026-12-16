//! ICMP errors the stack sends by itself.
//!
//! A destination-unreachable, time-exceeded or parameter-problem answer is
//! formed by the kernel, not by a socket, so no ALE layer sees it and the
//! persistent block does not stop it. Seen on Windows x64: two late QUIC
//! datagrams from the relay reached the carrier port the service had just
//! closed, and the guest answered "port unreachable" past the tunnel. Any
//! sender that reaches a closed port would get the same answer.
//!
//! While protection is on, these errors leave only through the tunnel (the
//! live permit) or over loopback. Neighbour discovery, router messages and
//! echo are informational ICMP and do not pass this layer.
use super::{condition, guid, io, packet, plan, Layer, Permit, Stage, GUID};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

/// The persistent part: loopback permitted, every other error blocked.
/// `isolated` narrows the block to the TEST-NET canary, as the boot filters.
/// `add(layer, permit, weight, conditions)` adds one persistent filter.
pub(super) fn persistent(
    isolated: bool,
    add: &mut dyn FnMut(GUID, bool, u8, Vec<FWPM_FILTER_CONDITION0>) -> io::Result<()>,
) -> io::Result<()> {
    let layers = Layer::ALL
        .into_iter()
        .filter(|layer| layer.stage == Stage::OutboundIcmpError);
    for planned in layers {
        let layer = guid(planned);
        let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
            addr: 0x7f00_0000,
            mask: 0xff00_0000,
        };
        let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
            addr: std::net::Ipv6Addr::LOCALHOST.octets(),
            prefixLength: 128,
        };
        let loopback = if planned.v6 {
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_V6_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut v6_loopback,
                },
            )
        } else {
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_V4_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut v4_loopback,
                },
            )
        };
        if plan::persistent_permits(planned).contains(&Permit::Loopback) {
            add(layer, true, Permit::Loopback.weight(), vec![loopback])?;
        }
        let mut canary = FWP_BYTE_ARRAY16::default();
        let mut restricted = vec![];
        if isolated && plan::block_is_canary_when_isolated(planned) {
            restricted.push(packet::canary(planned.v6, &mut canary));
        }
        if plan::blocks(planned) {
            add(layer, false, plan::BLOCK_WEIGHT, restricted)?;
        }
    }
    Ok(())
}
