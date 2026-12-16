//! Whether a changed physical path really moved the tunnel's carriers.
//!
//! The Windows tunnel records its physical path when it builds: the default
//! routes and, for each relay, the interface, source address and next hop,
//! or "unreachable" when the relay had no route at that moment. Right after
//! an address change the new address may still be tentative while the first
//! carrier is already dialled from it; the record then says "unreachable",
//! and half a second later the route reads "on 57 from <that address>". Taken
//! as a path change, it tore down a working tunnel and dialled again (about
//! 3 s on the Windows stand). Such a route only caught up with the carrier.
#[cfg(windows)]
use aegis_core::windows_tunnel::network;
use std::net::IpAddr;

/// One signature entry, as the tunnel records it.
pub(crate) type Entry = (u64, String, u32);

/// Key of a relay route entry; default route entries carry their metric.
const RELAY: u64 = u64::MAX;

/// Interface and source of a relay route entry, `None` when unreachable.
fn relay_route(path: &str) -> Option<(u32, IpAddr)> {
    // "{relay} on {index} from {source} via {next hop}"
    let mut words = path.split(' ');
    words.next()?;
    (words.next()? == "on").then_some(())?;
    let index = words.next()?.parse().ok()?;
    (words.next()? == "from").then_some(())?;
    let source = words.next()?.parse().ok()?;
    Some((index, source))
}

/// True when `old` and `new` differ only in relay routes that were
/// unreachable and now leave from the source address the live carrier was
/// dialled from (and by its interface, when the carrier was pinned to one).
/// Nothing moved then. Any other difference is a path change.
pub(crate) fn carrier_already_on(
    old: &[Entry],
    new: &[Entry],
    live: Option<(IpAddr, u32)>,
) -> bool {
    let Some((source, pinned)) = live else {
        return false;
    };
    if old.len() != new.len() {
        return false;
    }
    let mut changed = false;
    for (before, after) in old.iter().zip(new) {
        if before == after {
            continue;
        }
        let same_relay = before.1.split(' ').next() == after.1.split(' ').next();
        if before.0 != RELAY || after.0 != RELAY || !same_relay || relay_route(&before.1).is_some()
        {
            return false;
        }
        match relay_route(&after.1) {
            Some((index, from)) if from == source && (pinned == 0 || pinned == index) => {}
            _ => return false,
        }
        changed = true;
    }
    changed
}

/// The default routes outside the tunnel, plus the interface, source address
/// and next hop of each relay. A new address on the same interface and
/// gateway leaves the default routes as they were; the relay's source shows
/// it. A relay with no route at the moment is recorded as such.
#[cfg(windows)]
pub(crate) fn path_signature(
    luid: u64,
    pins: &[std::net::SocketAddr],
) -> std::io::Result<Vec<Entry>> {
    let mut signature = network::default_route_signature(luid)?;
    signature.extend(relay_paths(pins).into_iter().map(|path| (RELAY, path, 0)));
    Ok(signature)
}

/// Each relay's interface, source address and next hop, or "unreachable".
/// A rebuild's waits compare these after a reported network change.
#[cfg(windows)]
pub(crate) fn relay_paths(pins: &[std::net::SocketAddr]) -> Vec<String> {
    pins.iter()
        .map(|pin| match network::path_to(pin.ip()) {
            Ok((index, source, next_hop)) => {
                format!("{} on {index} from {source} via {next_hop}", pin.ip())
            }
            Err(_) => format!("{} unreachable", pin.ip()),
        })
        .collect()
}

/// The duplicate-address state of each relay's current source address, for
/// the path record (4 preferred, 1 tentative, 3 deprecated).
#[cfg(windows)]
pub(crate) fn source_states(pins: &[std::net::SocketAddr]) -> String {
    pins.iter()
        .map(|pin| match network::path_to(pin.ip()) {
            Ok((index, source, _)) => match network::address_state(index, source) {
                Ok(state) => format!("{source}={state}"),
                Err(error) => format!("{source}=?{}", error.raw_os_error().unwrap_or(0)),
            },
            Err(_) => format!("{}=unreachable", pin.ip()),
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_routes() -> Vec<Entry> {
        vec![(1_689_399_616_077_824, "192.168.64.1".into(), 256)]
    }

    fn with(relay: &str) -> Vec<Entry> {
        let mut signature = default_routes();
        signature.push((RELAY, relay.into(), 0));
        signature
    }

    fn live(source: &str, index: u32) -> Option<(IpAddr, u32)> {
        Some((source.parse().unwrap(), index))
    }

    const UNREACHABLE: &str = "192.168.64.1 unreachable";
    const ON_78: &str = "192.168.64.1 on 57 from 192.168.64.78 via 0.0.0.0";

    #[test]
    fn a_relay_route_catching_up_with_the_live_carrier_is_no_path_change() {
        let (old, new) = (with(UNREACHABLE), with(ON_78));
        assert!(carrier_already_on(&old, &new, live("192.168.64.78", 57)));
        // A carrier not pinned to an interface is matched by its source.
        assert!(carrier_already_on(&old, &new, live("192.168.64.78", 0)));
    }

    #[test]
    fn every_other_difference_is_a_path_change() {
        let (old, new) = (with(UNREACHABLE), with(ON_78));
        // The carrier left from another address or interface, or none lives.
        assert!(!carrier_already_on(&old, &new, live("192.168.64.77", 57)));
        assert!(!carrier_already_on(&old, &new, live("192.168.64.78", 12)));
        assert!(!carrier_already_on(&old, &new, None));
        // A reachable relay moved to another source, even the carrier's.
        let moved = with("192.168.64.1 on 57 from 192.168.64.77 via 0.0.0.0");
        assert!(!carrier_already_on(&moved, &new, live("192.168.64.78", 57)));
        // The relay became unreachable.
        assert!(!carrier_already_on(&new, &old, live("192.168.64.78", 57)));
        // The default routes changed too.
        let mut gateway = new.clone();
        gateway[0].1 = "192.168.1.1".into();
        assert!(!carrier_already_on(
            &old,
            &gateway,
            live("192.168.64.78", 57)
        ));
        // Another relay, or an entry more or less.
        let other = with("192.168.64.2 on 57 from 192.168.64.78 via 0.0.0.0");
        assert!(!carrier_already_on(&old, &other, live("192.168.64.78", 57)));
        assert!(!carrier_already_on(
            &old,
            &default_routes(),
            live("192.168.64.78", 57)
        ));
        // Nothing differs: nothing to accept.
        assert!(!carrier_already_on(&new, &new, live("192.168.64.78", 57)));
    }
}
