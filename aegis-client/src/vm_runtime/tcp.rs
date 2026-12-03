//! The inner TUN MTU does not bound outer TCP segments. Advertise a conservative
//! MSS before SYN so both directions work through a hypervisor/NAT PMTU blackhole.
use aegis_vm_detect::Assessment;
use tokio::net::{TcpStream, ToSocketAddrs};

/// Leaves room for maximum IPv4/TCP headers (120 bytes) under a 1280 path.
pub const GUEST_MSS: libc::c_int = 1160;

pub async fn connect_for(
    vm: &Assessment,
    address: impl ToSocketAddrs,
) -> std::io::Result<TcpStream> {
    #[cfg(target_os = "linux")]
    if vm.hypervisor.is_some() {
        return connect_guest(address).await;
    }
    let _ = vm;
    TcpStream::connect(address).await
}

#[cfg(target_os = "linux")]
async fn connect_guest(address: impl ToSocketAddrs) -> std::io::Result<TcpStream> {
    use tokio::net::TcpSocket;
    let mut last = std::io::Error::new(std::io::ErrorKind::InvalidInput, "no relay TCP address");
    // Same resolution and finite per-address attempts as TcpStream::connect.
    // The existing caller owns the one establishment deadline and admission.
    for peer in tokio::net::lookup_host(address).await? {
        let socket = if peer.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        configure(&socket, true)?;
        match socket.connect(peer).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(target_os = "linux")]
pub fn configure(socket: &tokio::net::TcpSocket, guest: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    if !guest {
        return Ok(());
    }
    let mss = GUEST_MSS;
    // SAFETY: owned live socket and an integer of the exact option size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&mss as *const libc::c_int).cast(),
            std::mem::size_of_val(&mss) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
