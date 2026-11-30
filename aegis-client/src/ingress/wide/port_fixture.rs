//! Fixture ports for tests that bind one protocol and then the other.
//!
//! `bind(…:0)` draws from the host ephemeral range and does not reserve the
//! same number in the other protocol. A later `bind(…:0)` can also reclaim a
//! number as soon as its socket is dropped. Retries stay in this module.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::time::{SystemTime, UNIX_EPOCH};

const ATTEMPTS: u32 = 32;

fn port_zero_floor() -> u16 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") {
            if let Some(low) = text.split_whitespace().next().and_then(|s| s.parse().ok()) {
                return low;
            }
        }
        // Linux default when the sysctl cannot be read.
        32_768
    }
    #[cfg(not(target_os = "linux"))]
    {
        // macOS and Windows give port 0 out of 49152..65535 unless reconfigured.
        49_152
    }
}

fn seed() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    std::process::id().wrapping_mul(0x9E37_79B1) ^ nanos
}

fn rejected(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    )
}

/// Hold `ip`'s UDP port and prove TCP could listen there, then release only TCP.
///
/// The caller binds TCP once. The port is below the kernel's port-0 range when
/// that range leaves unprivileged ports free, so a parallel `bind(…:0)` cannot
/// take the released TCP number. If the host has no such range, selection falls
/// back to paired `:0` binds; the gap between releasing TCP and the caller's
/// bind then remains, and only that fallback has it.
pub(super) fn hold_udp_with_tcp_free(ip: IpAddr) -> (UdpSocket, SocketAddr) {
    if let Some(held) = hold_below_port_zero(ip) {
        return held;
    }
    hold_ephemeral_pair(ip)
}

fn hold_below_port_zero(ip: IpAddr) -> Option<(UdpSocket, SocketAddr)> {
    let floor = port_zero_floor();
    if floor <= 1024 {
        return None;
    }
    let span = u32::from(floor - 1024);
    let start = seed() % span;
    let mut denied = 0u32;
    for attempt in 0..ATTEMPTS {
        let port = 1024 + ((start + attempt.wrapping_mul(997)) % span) as u16;
        let address = SocketAddr::new(ip, port);
        let udp = match UdpSocket::bind(address) {
            Ok(socket) => socket,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                denied += 1;
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("fixture UDP bind {address}: {error}"),
        };
        match TcpListener::bind(address) {
            Ok(tcp) => {
                drop(tcp);
                return Some((udp, address));
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                denied += 1;
                drop(udp);
            }
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => drop(udp),
            Err(error) => panic!("fixture TCP bind {address}: {error}"),
        }
    }
    if denied == ATTEMPTS {
        return None;
    }
    panic!("no loopback port below ephemeral floor {floor} was free for both TCP and UDP");
}

fn hold_ephemeral_pair(ip: IpAddr) -> (UdpSocket, SocketAddr) {
    // Keep rejected UDP sockets until a pair is found so port 0 cannot draw
    // them again. Dropping TCP is the caller's bind; this path is only the
    // fallback when no port sits below the ephemeral range.
    let mut rejected_udp = Vec::with_capacity(ATTEMPTS as usize);
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let udp = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("fixture UDP :0");
        let address = udp.local_addr().expect("fixture UDP address");
        match TcpListener::bind(address) {
            Ok(tcp) => {
                drop(tcp);
                drop(rejected_udp);
                return (udp, address);
            }
            Err(error) if rejected(&error) => {
                last = Some(error);
                rejected_udp.push(udp);
            }
            Err(error) => panic!("fixture TCP bind {address}: {error}"),
        }
    }
    panic!("no UDP :0 port had a free TCP twin after {ATTEMPTS} tries: {last:?}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_udp_leaves_the_same_port_free_for_tcp() {
        let floor = port_zero_floor();
        for ip in [
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ] {
            let (udp, address) = hold_udp_with_tcp_free(ip);
            assert_eq!(udp.local_addr().unwrap(), address);
            assert_ne!(address.port(), 0);
            if floor > 1024 {
                assert!(
                    address.port() < floor,
                    "{address} is inside the port-0 range"
                );
            }
            assert_eq!(
                UdpSocket::bind(address).unwrap_err().kind(),
                io::ErrorKind::AddrInUse
            );
            drop(TcpListener::bind(address).expect("TCP is free while UDP stays held"));
            assert_eq!(udp.local_addr().unwrap(), address);
        }
    }
}
