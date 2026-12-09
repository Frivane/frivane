//! Android carrier dial. `socket`, then VpnService.protect, then connect.
//! The non-Android dial stays in `connect_carrier_tcp` and is not used here.

use std::io;
use std::net::SocketAddr;

use tokio::net::{lookup_host, TcpStream};

pub(super) async fn connect_protected(
    address: impl tokio::net::ToSocketAddrs,
) -> io::Result<TcpStream> {
    let mut last = None;
    let mut any = false;
    for addr in lookup_host(address).await? {
        any = true;
        match dial(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Err(error),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            if any {
                io::ErrorKind::ConnectionRefused
            } else {
                io::ErrorKind::NotFound
            },
            "android relay dial failed",
        )
    }))
}

async fn dial(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = crate::android_protect::new_socket(addr, false)?;
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(error) => return Err(error),
    }
    let std_stream: std::net::TcpStream = socket.into();
    std_stream.set_nonblocking(true)?;
    let stream = TcpStream::from_std(std_stream)?;
    loop {
        stream.writable().await?;
        match stream.take_error()? {
            Some(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => continue,
            Some(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Some(error) => return Err(error),
            None => return Ok(stream),
        }
    }
}
