//! Loopback ports for tests that release a number and bind it again.
//!
//! A port taken from `bind(…:0)` goes back into the ephemeral range as soon as
//! the socket is dropped, and the other protocol's namespace is separate.
//! Selection retries live only here. The checked bind stays a single attempt.

#![allow(dead_code)]

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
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

/// Bind one socket. Prefer a port `bind(…:0)` will not be given. Fall back to
/// port 0 only when every candidate below that range is privileged.
fn bind_below_or_zero<T>(
    mut bind_port: impl FnMut(u16) -> io::Result<T>,
    mut bind_zero: impl FnMut() -> io::Result<T>,
) -> T {
    let floor = port_zero_floor();
    if floor > 1024 {
        let span = u32::from(floor - 1024);
        let start = seed() % span;
        let mut denied = 0u32;
        for attempt in 0..ATTEMPTS {
            let port = 1024 + ((start + attempt.wrapping_mul(997)) % span) as u16;
            match bind_port(port) {
                Ok(bound) => return bound,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => denied += 1,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("fixture bind 127.0.0.1:{port}: {error}"),
            }
        }
        if denied < ATTEMPTS {
            panic!("no loopback port below ephemeral floor {floor} was free");
        }
    }
    let mut last = None;
    for _ in 0..ATTEMPTS {
        match bind_zero() {
            Ok(bound) => return bound,
            Err(error) if rejected(&error) => last = Some(error),
            Err(error) => panic!("fixture bind :0: {error}"),
        }
    }
    panic!("no ephemeral loopback port after {ATTEMPTS} tries: {last:?}");
}

pub fn bind_udp_v4() -> UdpSocket {
    bind_below_or_zero(
        |port| UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
        || UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
    )
}

pub fn bind_tcp_v4() -> TcpListener {
    bind_below_or_zero(
        |port| TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
        || TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
    )
}

/// Prove one `127.0.0.1` port can take both TCP and UDP, then release both.
///
/// `bind(…:0)` will not be given this number when it lies below the ephemeral
/// range. The only remaining collision is another explicit bind of this exact
/// port between the release and the caller's bind.
pub fn claim_v4_free_for_both() -> SocketAddr {
    let floor = port_zero_floor();
    if floor > 1024 {
        let span = u32::from(floor - 1024);
        let start = seed() % span;
        let mut denied = 0u32;
        for attempt in 0..ATTEMPTS {
            let port = 1024 + ((start + attempt.wrapping_mul(997)) % span) as u16;
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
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
                    drop(udp);
                    return address;
                }
                Err(error) if rejected(&error) => {
                    if error.kind() == io::ErrorKind::PermissionDenied {
                        denied += 1;
                    }
                    drop(udp);
                }
                Err(error) => panic!("fixture TCP bind {address}: {error}"),
            }
        }
        if denied < ATTEMPTS {
            panic!("no loopback port below ephemeral floor {floor} was free for both TCP and UDP");
        }
    }
    let mut rejected_udp = Vec::new();
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("fixture UDP :0");
        let address = udp.local_addr().expect("fixture UDP address");
        match TcpListener::bind(address) {
            Ok(tcp) => {
                drop(tcp);
                drop(udp);
                drop(rejected_udp);
                return address;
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
