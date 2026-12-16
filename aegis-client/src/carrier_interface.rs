//! The physical interface Windows carrier sockets leave by.
//!
//! The Windows system tunnel captures 0/1 and 128/1. Its relay host routes
//! leave by the physical interface, but while the network changes they
//! disappear with that interface. A carrier dial made in that moment then
//! followed the capture routes into the tunnel itself, where it can only be
//! dropped, and waited for its connect timeout. The service records the
//! interface of each relay's own route when it builds the tunnel; every
//! carrier socket is pinned to it with `IP_UNICAST_IF` / `IPV6_UNICAST_IF`,
//! and a peer that is not one of those relays to the first interface of its
//! family. Review 2026-12-12: two relays of one family on different
//! interfaces both took the first one's, and the second relay's dials left
//! by an interface its route does not use. A pinned
//! dial over an interface that has gone fails at once, so the next attempt
//! starts on the rebuilt path. Nothing is pinned until the service sets an
//! interface, and nothing at all on other systems.
use std::net::{IpAddr, SocketAddr};

/// The interfaces the service set; none before it builds the tunnel.
static CURRENT: std::sync::Mutex<Option<Interfaces>> = std::sync::Mutex::new(None);

/// The physical interface of each relay route the tunnel built.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Interfaces {
    /// Each relay address with the interface of its own route.
    relays: Vec<(IpAddr, u32)>,
    /// The first relay route's interface of each family, for other peers.
    ipv4: u32,
    ipv6: u32,
}

impl Interfaces {
    fn for_peer(&self, peer: SocketAddr) -> Option<u32> {
        let index = self
            .relays
            .iter()
            .find(|(relay, _)| *relay == peer.ip())
            .map(|(_, index)| *index)
            .unwrap_or(if peer.is_ipv4() { self.ipv4 } else { self.ipv6 });
        (index != 0).then_some(index)
    }
}

/// Source address and pinned interface (zero: none) of the latest carrier
/// TCP connection, for the tunnel's path check.
static LIVE: std::sync::Mutex<Option<(std::net::IpAddr, u32)>> = std::sync::Mutex::new(None);

/// Source address and pinned interface of the latest carrier connection.
pub(crate) fn live_source() -> Option<(std::net::IpAddr, u32)> {
    LIVE.lock().ok().and_then(|live| *live)
}

/// Record the interfaces of the relay routes the tunnel built.
pub(crate) fn set(interfaces: Interfaces) {
    if let Ok(mut current) = CURRENT.lock() {
        *current = Some(interfaces);
    }
}

/// The interface a carrier socket to `peer` must leave by, if one is set.
pub(crate) fn for_peer(peer: SocketAddr) -> Option<u32> {
    CURRENT.lock().ok()?.as_ref()?.for_peer(peer)
}

/// The interfaces of the routes the tunnel built, one per relay address.
/// An index of zero leaves that relay, or that family, unpinned.
pub(crate) fn from_routes(routes: impl IntoIterator<Item = (SocketAddr, u32)>) -> Interfaces {
    let mut interfaces = Interfaces::default();
    for (pin, index) in routes {
        if !interfaces
            .relays
            .iter()
            .any(|(relay, _)| *relay == pin.ip())
        {
            interfaces.relays.push((pin.ip(), index));
        }
        let slot = if pin.is_ipv4() {
            &mut interfaces.ipv4
        } else {
            &mut interfaces.ipv6
        };
        if *slot == 0 {
            *slot = index;
        }
    }
    interfaces
}

/// Pin a carrier socket to `peer` before it connects or sends.
#[cfg(windows)]
pub(crate) fn pin(
    socket: std::os::windows::io::RawSocket,
    peer: SocketAddr,
) -> std::io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET_ERROR,
    };
    let Some(index) = for_peer(peer) else {
        return Ok(());
    };
    // IPv4 takes the index in network byte order, IPv6 in host order.
    let (level, name, value) = if peer.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    };
    // SAFETY: a live socket and a 4-byte option value of the documented type.
    let result = unsafe {
        setsockopt(
            socket as usize,
            level,
            name,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Connect a carrier TCP socket, pinned when the service set an interface.
#[cfg(windows)]
pub(crate) async fn connect_tcp(
    address: impl tokio::net::ToSocketAddrs,
) -> std::io::Result<tokio::net::TcpStream> {
    use std::os::windows::io::AsRawSocket;
    let mut last = std::io::Error::new(std::io::ErrorKind::InvalidInput, "no relay TCP address");
    // Same resolution and per-address order as TcpStream::connect.
    for peer in tokio::net::lookup_host(address).await? {
        let socket = if peer.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        pin(socket.as_raw_socket(), peer)?;
        let started = std::time::Instant::now();
        let result = socket.connect(peer).await;
        // Opt-in path record: which flow dialled, from which local address
        // and port (the carrier connection's identity), and how it ended.
        let pinned = for_peer(peer).unwrap_or(0);
        crate::windows_path_events::note_global(format_args!(
            "carrier tcp flow={} ms={} if={pinned} {}",
            crate::windows_path_events::current_flow(),
            started.elapsed().as_millis(),
            match &result {
                Ok(stream) => {
                    let buffers = socket2::SockRef::from(stream);
                    format!(
                        "local={} sndbuf={} rcvbuf={}",
                        stream
                            .local_addr()
                            .map_or_else(|error| format!("? {error}"), |a| a.to_string()),
                        buffers.send_buffer_size().unwrap_or(0),
                        buffers.recv_buffer_size().unwrap_or(0)
                    )
                }
                Err(error) => format!("error={error}"),
            }
        ));
        match result {
            Ok(stream) => {
                if let (Ok(local), Ok(mut live)) = (stream.local_addr(), LIVE.lock()) {
                    *live = Some((local.ip(), pinned));
                }
                crate::windows_relay_pace::register_carrier(
                    stream.as_raw_socket(),
                    stream.local_addr().map_or(0, |local| local.port()),
                );
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// The relays whose physical path [`route_now`] checks.
#[cfg(windows)]
static RELAYS: std::sync::Mutex<Vec<std::net::IpAddr>> = std::sync::Mutex::new(Vec::new());

/// Record the relays and let the carrier classification ask whether a
/// physical route and source to any of them exist right now.
#[cfg(windows)]
pub(crate) fn watch_relays(relays: &[SocketAddr]) {
    if let Ok(mut known) = RELAYS.lock() {
        *known = relays.iter().map(SocketAddr::ip).collect();
    }
    aegis_client::carrier_session::set_route_probe(route_now);
}

/// Whether some relay has a route and a source address on this device now.
#[cfg(windows)]
fn route_now() -> bool {
    let Ok(relays) = RELAYS.lock() else {
        return true;
    };
    relays.is_empty()
        || relays
            .iter()
            .any(|relay| aegis_core::windows_tunnel::network::path_to(*relay).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review 2026-12-12: the second IPv4 relay's route is on interface 8;
    /// its carrier sockets must leave by 8, not by the first relay's 7.
    #[test]
    fn each_relay_takes_its_own_route_interface() {
        let interfaces = from_routes([
            ("192.0.2.1:443".parse().unwrap(), 7),
            ("[2001:db8::1]:443".parse().unwrap(), 9),
            ("192.0.2.2:443".parse().unwrap(), 8),
        ]);
        assert_eq!(
            interfaces.for_peer("192.0.2.1:443".parse().unwrap()),
            Some(7)
        );
        assert_eq!(
            interfaces.for_peer("192.0.2.2:8443".parse().unwrap()),
            Some(8)
        );
        assert_eq!(
            interfaces.for_peer("[2001:db8::1]:443".parse().unwrap()),
            Some(9)
        );
    }

    #[test]
    fn another_peer_takes_the_first_interface_of_its_family() {
        let interfaces = from_routes([
            ("192.0.2.1:443".parse().unwrap(), 7),
            ("192.0.2.2:443".parse().unwrap(), 8),
        ]);
        assert_eq!(
            interfaces.for_peer("198.51.100.9:443".parse().unwrap()),
            Some(7)
        );
        assert_eq!(
            interfaces.for_peer("[2001:db8::7]:443".parse().unwrap()),
            None
        );
    }

    #[test]
    fn an_unset_family_or_relay_is_not_pinned() {
        assert_eq!(
            Interfaces::default().for_peer("192.0.2.1:443".parse().unwrap()),
            None
        );
        let interfaces = from_routes([
            ("192.0.2.1:443".parse().unwrap(), 0),
            ("192.0.2.2:443".parse().unwrap(), 5),
        ]);
        assert_eq!(interfaces.for_peer("192.0.2.1:443".parse().unwrap()), None);
        assert_eq!(
            interfaces.for_peer("192.0.2.2:443".parse().unwrap()),
            Some(5)
        );
        assert_eq!(
            interfaces.for_peer("[2001:db8::1]:443".parse().unwrap()),
            None
        );
    }
}
