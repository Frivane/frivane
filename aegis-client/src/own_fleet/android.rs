//! Common Rust entry point for the separate Android transport branch.
//! The JNI wrapper implements only VpnService.protect; fleet admission,
//! held inputs and the server loop are `held` and aegis-core's `opener`.
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::SocketAddr,
    os::fd::{AsFd, BorrowedFd},
};

pub trait SocketProtector {
    /// Return Ok only when VpnService.protect returned true. Never log the
    /// descriptor, peer, invitation, key or the wrapper's exception message.
    fn protect(&self, socket: BorrowedFd<'_>) -> io::Result<()>;
}

/// Create a new unconnected TCP/QUIC socket and protect it before the carrier
/// receives it. A protection failure drops the descriptor, is terminal and
/// must not be wrapped in a retryable dial error or cause legacy fallback.
/// Every relay/control/refresh socket needs this path, including later
/// sockets from a carrier pool. Enrollment retains its own protected opener.
pub fn new_socket(
    peer: SocketAddr,
    datagram: bool,
    protector: &impl SocketProtector,
) -> io::Result<Socket> {
    let (kind, protocol) = if datagram {
        (Type::DGRAM, Protocol::UDP)
    } else {
        (Type::STREAM, Protocol::TCP)
    };
    let socket = Socket::new(Domain::for_address(peer), kind, Some(protocol))?;
    socket.set_nonblocking(true)?;
    protector.protect(socket.as_fd()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VPN socket protection refused",
        )
    })?;
    Ok(socket)
}
