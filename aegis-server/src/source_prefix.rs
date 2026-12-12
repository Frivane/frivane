//! The network source that per-source limits are keyed by.
use std::net::IpAddr;

/// One network source: an IPv4 address or an IPv6 /64 (one subscriber
/// allocation). IPv4-mapped IPv6 is the IPv4 address. A relay forwarder
/// supplies the end-client address it trusts, or `Unknown` without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Source {
    V4([u8; 4]),
    V6Prefix([u8; 8]),
    Unknown,
    /// Every client behind one of the operator's own first hops, whose full
    /// address this is. `first_hop_peers` decides which peers these are.
    FirstHop(IpAddr),
}

impl Source {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(ip) => Self::V4(ip.octets()),
                None => {
                    let mut prefix = [0; 8];
                    prefix.copy_from_slice(&ip.octets()[..8]);
                    Self::V6Prefix(prefix)
                }
            },
        }
    }
}

#[cfg(test)]
#[path = "source_prefix_tests.rs"]
mod tests;
