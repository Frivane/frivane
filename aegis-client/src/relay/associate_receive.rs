//! Receive result of the local SOCKS UDP socket.

use std::io;
use std::net::SocketAddr;

/// `None`: no datagram, keep receiving. After a reply is sent to a port that
/// its application has closed, Windows reports that ICMP answer as
/// `ConnectionReset` on the next receive. The socket itself is still usable.
pub(super) fn datagram(
    received: io::Result<(usize, SocketAddr)>,
) -> io::Result<Option<(usize, SocketAddr)>> {
    match received {
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => Ok(None),
        other => other.map(Some),
    }
}
