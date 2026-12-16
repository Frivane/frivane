//! Socket factories shared by the QUIC carriers.
use std::net::SocketAddr;

/// The enrolled QUIC client socket for `peer`: the same bind as the MASQUE
/// paths' `quinn::Endpoint::client(masque::quic_client_bind_addr(peer))`,
/// owned here so that its received bytes can be counted. An IPv4 relay gets
/// an IPv4 socket (a dual-stack one could share the port of live IPv4 relay
/// egress on Darwin); an IPv6 relay keeps quinn's dual-stack IPv6 bind.
pub(super) fn enrolled_client_socket(
    peer: std::net::SocketAddr,
) -> std::io::Result<std::net::UdpSocket> {
    let addr = super::masque::quic_client_bind_addr(peer);
    #[cfg(target_os = "android")]
    let socket = crate::android_protect::new_socket(peer, true)?;
    #[cfg(not(target_os = "android"))]
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    #[cfg(windows)]
    crate::carrier_interface::pin(
        std::os::windows::io::AsRawSocket::as_raw_socket(&socket),
        addr,
    )?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// The socket `quinn::Endpoint::client` binds: the unspecified address of the
/// relay's family, port 0, a dual-stack attempt for IPv6, no reuse options.
pub(super) fn bind_quic_client_socket(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    #[cfg(target_os = "android")]
    let socket = crate::android_protect::new_socket(addr, true)?;
    #[cfg(not(target_os = "android"))]
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    #[cfg(windows)]
    crate::carrier_interface::pin(
        std::os::windows::io::AsRawSocket::as_raw_socket(&socket),
        addr,
    )?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}
