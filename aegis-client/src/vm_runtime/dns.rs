//! Hypervisor-local DNS cannot be reached from a remote relay. Carry plain DNS
//! to the configured remote upstream instead, for both TCP fallback and UDP.
//! This changes the relay target only; there is never a native resolver dial.
use aegis_vm_detect::Assessment;
use std::net::{IpAddr, SocketAddr};

pub fn target_for(
    vm: &Assessment,
    host: &str,
    port: u16,
    upstream: SocketAddr,
) -> Option<SocketAddr> {
    if vm.hypervisor.is_none() || port != 53 {
        return None;
    }
    let private = match host.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    };
    private.then_some(upstream)
}

pub fn relay_target(host: String, port: u16, upstream: SocketAddr) -> (String, u16) {
    match target_for(super::assessment(), &host, port, upstream) {
        Some(target) => (target.ip().to_string(), target.port()),
        None => (host, port),
    }
}
