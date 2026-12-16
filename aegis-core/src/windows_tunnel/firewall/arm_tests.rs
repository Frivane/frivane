//! One tunnel attempt rewrites the persistent protection once.
//!
//! The service arms the persistent filters before recovery and adapter setup
//! (`protect_control`) and then only adds the live interface permit
//! (`permit_armed`). These tests run with a separate provider whose filters are
//! scoped to the test executable, as the other firewall tests do.
use super::*;
use crate::windows_tunnel_filter_plan::RelayPin;
use crate::windows_tunnel_filter_timing::{Outcome, LOG};
use std::net::IpAddr;

const PINS: [&str; 2] = ["192.0.2.1:443", "[2001:db8::1]:443"];

fn pins() -> Vec<SocketAddr> {
    PINS.iter().map(|pin| pin.parse().unwrap()).collect()
}

/// Filters of `provider` on each planned layer.
fn filters(provider: GUID) -> Vec<(Layer, usize)> {
    let engine = Engine::open().unwrap();
    Layer::ALL
        .into_iter()
        .map(|layer| {
            (
                layer,
                enumerate_layer(&engine, provider, guid(layer))
                    .unwrap()
                    .len(),
            )
        })
        .collect()
}

/// Persistent filters one installation holds on `layer`, counted from the
/// plan: every permit of the layer, its block and, on the boot layers, the
/// boot loopback permit and block. Isolated validation leaves out the
/// machine-wide DHCP permit; an ordinary installation has it.
fn persistent(layer: Layer, isolated: bool, relays: &[SocketAddr]) -> usize {
    let family: Vec<&SocketAddr> = relays.iter().filter(|r| r.is_ipv6() == layer.v6).collect();
    let permits: usize = plan::persistent_permits(layer)
        .iter()
        .map(|permit| match permit {
            Permit::Loopback => 1,
            Permit::RelayEndpoint => match plan::relay_pin(layer) {
                Some(RelayPin::Address) => {
                    let mut addresses: Vec<IpAddr> = family.iter().map(|r| r.ip()).collect();
                    addresses.sort();
                    addresses.dedup();
                    addresses.len()
                }
                // TCP and UDP for each pinned endpoint.
                Some(_) => 2 * family.len(),
                None => 0,
            },
            Permit::Dhcp => usize::from(!isolated),
            Permit::NeighborDiscovery => plan::neighbor_matches(layer).len(),
        })
        .sum();
    let boot = if Layer::BOOT.contains(&layer) { 2 } else { 0 };
    permits + usize::from(plan::blocks(layer)) + boot
}

fn rewrites() -> usize {
    LOG.drain()
        .iter()
        .filter(|done| done.label == "protection" && done.outcome == Outcome::Committed)
        .count()
}

#[test]
#[ignore = "administrator; separate WFP provider scoped to the test EXE"]
fn an_attempt_rewrites_protection_once_and_keeps_the_same_filters() {
    let exe = std::env::current_exe().unwrap();
    let luid = super::super::network::native_route("192.0.2.123".parse().unwrap())
        .unwrap()
        .luid;
    let cleanup = ScopedProtection {
        permit: None,
        provider: GUID::from_u128(rand::random()),
        sublayer: GUID::from_u128(rand::random()),
    };
    let arm = || {
        install_with_identity(
            &exe,
            &pins(),
            Some(&exe),
            cleanup.provider,
            cleanup.sublayer,
            &Layer::ALL,
        )
        .unwrap()
    };
    let permit =
        || TunnelPermit::new(luid, Some(&exe), cleanup.provider, cleanup.sublayer).unwrap();

    // Earlier attempts: arm, then arm again together with the permit.
    LOG.drain();
    arm();
    arm();
    let twice = permit();
    assert_eq!(rewrites(), 2);
    let earlier = filters(cleanup.provider);
    drop(twice);

    // This build: arm once, then only the permit.
    arm();
    let once = permit();
    assert_eq!(
        rewrites(),
        1,
        "one attempt rewrites the persistent filters once"
    );
    let now = filters(cleanup.provider);
    assert_eq!(now, earlier, "the same filters on every layer");
    for (layer, count) in &now {
        let expected = persistent(*layer, true, &pins()) + plan::tunnel_permits(*layer).len();
        assert_eq!(
            *count,
            expected,
            "{}: persistent and live filters",
            layer.name()
        );
    }
    drop(once);
    let without = filters(cleanup.provider);
    for ((layer, with), (_, after)) in now.iter().zip(&without) {
        assert_eq!(
            with - after,
            plan::tunnel_permits(*layer).len(),
            "{}: only the live permits leave with the session",
            layer.name()
        );
        assert_eq!(
            *after,
            persistent(*layer, true, &pins()),
            "{}",
            layer.name()
        );
    }
}

/// ICMP types of the IPv6 ICMP permits on `layer` that carry no remote
/// address condition, read back from the installed filters.
fn icmpv6_types_from_any_address(engine: &Engine, provider: GUID, layer: Layer) -> Vec<u16> {
    let mut types = vec![];
    for id in enumerate_layer(engine, provider, guid(layer)).unwrap() {
        let mut raw = ptr::null_mut();
        check(unsafe { FwpmFilterGetById0(engine.0, id, &mut raw) }).unwrap();
        let _memory = Memory(raw.cast());
        let filter = unsafe { &*raw };
        if filter.action.r#type != FWP_ACTION_PERMIT {
            continue;
        }
        let (mut icmpv6, mut icmp_type, mut remote) = (false, None, false);
        for index in 0..filter.numFilterConditions as usize {
            let condition = unsafe { &*filter.filterCondition.add(index) };
            let (key, value) = (&condition.fieldKey, &condition.conditionValue);
            if same(key, &FWPM_CONDITION_IP_PROTOCOL) && value.r#type == FWP_UINT8 {
                icmpv6 = unsafe { value.Anonymous.uint8 } == 58;
            } else if same(key, &FWPM_CONDITION_IP_LOCAL_PORT) && value.r#type == FWP_UINT16 {
                icmp_type = Some(unsafe { value.Anonymous.uint16 });
            } else if same(key, &FWPM_CONDITION_IP_REMOTE_ADDRESS) {
                remote = true;
            }
        }
        if let (true, Some(icmp_type), false) = (icmpv6, icmp_type, remote) {
            types.push(icmp_type);
        }
    }
    types.sort_unstable();
    types
}

/// RFC 4861: an on-link neighbour (a self-hosted server on the same IPv6
/// LAN) may solicit and advertise from its global address, and the answer
/// goes to that address. Physical PC, 15.12 (hw-own2, hw-wt1): the relay was
/// lost about 15 s after connect. Solicitations and advertisements pass to
/// and from any address where WFP sees the ICMP type; router messages and
/// redirects keep their link-local limits.
#[test]
#[ignore = "administrator; separate WFP provider scoped to the test EXE"]
fn neighbour_solicitation_and_advertisement_pass_from_any_address() {
    let exe = std::env::current_exe().unwrap();
    let cleanup = ScopedProtection {
        permit: None,
        provider: GUID::from_u128(rand::random()),
        sublayer: GUID::from_u128(rand::random()),
    };
    install_with_identity(
        &exe,
        &pins(),
        Some(&exe),
        cleanup.provider,
        cleanup.sublayer,
        &Layer::ALL,
    )
    .unwrap();
    let engine = Engine::open().unwrap();
    for layer in Layer::ALL.into_iter().filter(|layer| layer.v6) {
        let expected: &[u16] = if layer.carries_ports() {
            &[135, 136]
        } else {
            &[]
        };
        assert_eq!(
            icmpv6_types_from_any_address(&engine, cleanup.provider, layer),
            expected,
            "{}",
            layer.name()
        );
    }
}
