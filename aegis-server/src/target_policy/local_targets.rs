//! Fresh OS interface inventory, including public addresses of the relay itself.
//! No DNS/probe/dial is used to determine ownership. Failure is fail-closed.
use std::io;
use std::net::IpAddr;

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    }
}

pub(super) fn is_local_target(ip: IpAddr) -> io::Result<bool> {
    let ip = canonical(ip);
    Ok(interface_addresses()?
        .into_iter()
        .any(|local| canonical(local) == ip))
}

#[cfg(unix)]
pub(super) fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            // SAFETY: this list was allocated by successful getifaddrs below.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let mut head = std::ptr::null_mut();
    // SAFETY: head is valid out storage; the returned list lives until Drop.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = Interfaces(head);
    let mut cursor = list.0;
    let mut addresses = Vec::new();
    while !cursor.is_null() {
        // SAFETY: getifaddrs supplies a linked list and family-tagged sockaddr
        // pointers. Read only a matching sockaddr type, while list is alive.
        unsafe {
            let entry = &*cursor;
            if !entry.ifa_addr.is_null() {
                match i32::from((*entry.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                        addresses.push(IpAddr::V4(Ipv4Addr::from(
                            addr.sin_addr.s_addr.to_ne_bytes(),
                        )));
                    }
                    libc::AF_INET6 => {
                        let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                        addresses.push(IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cursor = entry.ifa_next;
        }
    }
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no interface addresses",
        ));
    }
    Ok(addresses)
}

#[cfg(not(unix))]
pub(super) fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface inventory requires Unix",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_interface_addresses_are_denied_including_mapped_ipv4() {
        for ip in interface_addresses().unwrap() {
            assert!(is_local_target(ip).unwrap());
            if let IpAddr::V4(ip) = ip {
                assert!(is_local_target(IpAddr::V6(ip.to_ipv6_mapped())).unwrap());
            }
        }
    }
}
