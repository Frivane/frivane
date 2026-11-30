//! Transparent ingress must prove a destination outside its own listener.
use std::{io, net::SocketAddr};

pub(super) fn reject_listener_destination(
    destination: SocketAddr,
    listener: SocketAddr,
) -> io::Result<SocketAddr> {
    let destination_ip = destination.ip().to_canonical();
    let listener_ip = listener.ip().to_canonical();
    if destination.port() == listener.port()
        && (destination_ip == listener_ip
            || (listener_ip.is_unspecified() && local_address(destination_ip)?))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "direct connection to wide listener rejected: original destination is the listener",
        ));
    }
    Ok(destination)
}

fn local_address(ip: std::net::IpAddr) -> io::Result<bool> {
    if ip.is_loopback() {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        let mut head = std::ptr::null_mut();
        // SAFETY: getifaddrs initializes head on success; all nodes remain
        // valid until the matching freeifaddrs after traversal.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut node = head;
        let mut found = false;
        while !node.is_null() {
            // SAFETY: node belongs to the live getifaddrs list. Check family
            // before reading the appropriately sized sockaddr variant.
            unsafe {
                let addr = (*node).ifa_addr;
                if !addr.is_null() {
                    let candidate = match (*addr).sa_family as i32 {
                        libc::AF_INET => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                            (*(addr as *const libc::sockaddr_in))
                                .sin_addr
                                .s_addr
                                .to_ne_bytes(),
                        ))),
                        libc::AF_INET6 => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                            (*(addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr,
                        ))),
                        _ => None,
                    };
                    found |= candidate.is_some_and(|candidate| candidate.to_canonical() == ip);
                }
                node = (*node).ifa_next;
            }
        }
        unsafe {
            libc::freeifaddrs(head);
        }
        Ok(found)
    }
    #[cfg(not(unix))]
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_wide_destination_refuses_scoped_wildcard_and_mapped_self() {
        for (target, listen) in [
            ("127.0.0.1:15080", "127.0.0.1:15080"),
            ("127.0.0.1:15080", "0.0.0.0:15080"),
            ("[::1]:15080", "[::]:15080"),
            ("[::ffff:127.0.0.1]:15080", "127.0.0.1:15080"),
        ] {
            assert_eq!(
                reject_listener_destination(target.parse().unwrap(), listen.parse().unwrap())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        for (target, listen) in [
            ("192.0.2.1:443", "0.0.0.0:15080"),
            ("192.0.2.1:15080", "127.0.0.1:15080"),
            ("192.0.2.1:15080", "0.0.0.0:15080"),
            ("[2001:db8::1]:443", "[::]:15080"),
        ] {
            let target = target.parse().unwrap();
            assert_eq!(
                reject_listener_destination(target, listen.parse().unwrap()).unwrap(),
                target
            );
        }
    }
}
