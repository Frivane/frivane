//! B-14 socket FD handoff from the source-owned privileged slice broker.
#![cfg(target_os = "linux")]

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

const PATH: &str = "/run/aegis-auto-gateway/fd.sock";
const MAX_REPLY: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn code(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    fn sock_type(self) -> libc::c_int {
        match self {
            Self::Tcp => libc::SOCK_STREAM,
            Self::Udp => libc::SOCK_DGRAM,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Request {
    Listener {
        transport: Transport,
        listen: SocketAddrV4,
    },
    Reply {
        bind: SocketAddrV4,
        peer: SocketAddrV4,
    },
}

fn socket_address(value: SocketAddr) -> Result<SocketAddrV4> {
    match value {
        SocketAddr::V4(addr) if addr.port() != 0 => Ok(addr),
        _ => bail!("gateway FD broker requires numeric IPv4 and a nonzero port"),
    }
}

fn packet(request: Request) -> Value {
    match request {
        Request::Listener { transport, listen } => json!({
            "schema": 1, "action": "listener", "transport": transport.code(),
            "listen": {"ip": listen.ip().to_string(), "port": listen.port()},
        }),
        Request::Reply { bind, peer } => json!({
            "schema": 1, "action": "reply", "transport": "udp",
            "bind": {"ip": bind.ip().to_string(), "port": bind.port()},
            "peer": {"ip": peer.ip().to_string(), "port": peer.port()},
        }),
    }
}

fn connect() -> Result<OwnedFd> {
    let parent = fs::symlink_metadata("/run/aegis-auto-gateway")?;
    let leaf = fs::symlink_metadata(PATH)?;
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if !crate::gateway_authority::helper_socket_custody_admits(uid, gid, &parent, &leaf) {
        bail!("gateway broker socket path custody changed");
    }
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path = PATH.as_bytes();
    if path.len() >= address.sun_path.len() {
        bail!("gateway broker path exceeds UNIX socket limit");
    }
    for (target, source) in address.sun_path.iter_mut().zip(path) {
        *target = *source as libc::c_char;
    }
    let length = (size_of::<libc::sa_family_t>() + path.len() + 1) as libc::socklen_t;
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 500_000,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const timeout).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    if unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), length) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let after = fs::symlink_metadata(PATH)?;
    if (after.dev(), after.ino()) != (leaf.dev(), leaf.ino()) {
        bail!("gateway broker socket replaced during connect");
    }
    Ok(socket)
}

fn broker_peer(socket: &OwnedFd) -> Result<OwnedFd> {
    let mut creds: libc::ucred = unsafe { zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut creds).cast(),
            &raw mut len,
        )
    } != 0
        || !trusted_peer_credentials(&creds, len)
    {
        bail!("gateway socket broker peer identity unavailable");
    }
    // The broker is undumpable and `/proc/<pid>` access is unavailable to
    // this capless process. PID1/cgroup/source proof belongs to the broker
    // before it publishes the root-owned private socket; retain the peer's
    // kernel credentials and pidfd through the complete FD exchange.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, creds.pid, 0) };
    if pidfd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let held = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
    pidfd_live(&held)?;
    Ok(held)
}

fn trusted_peer_credentials(creds: &libc::ucred, len: libc::socklen_t) -> bool {
    len as usize == size_of::<libc::ucred>() && creds.uid == 0 && creds.pid > 1
}

fn pidfd_live(fd: &OwnedFd) -> Result<()> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&raw mut poll, 1, 0) } != 0 || poll.revents != 0 {
        bail!("gateway socket broker process exited");
    }
    Ok(())
}

fn recv_one_fd(socket: &OwnedFd) -> Result<OwnedFd> {
    let mut reply = [0u8; MAX_REPLY];
    let mut control = [0usize; 8];
    let mut vector = libc::iovec {
        iov_base: reply.as_mut_ptr().cast(),
        iov_len: reply.len(),
    };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &raw mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of::<[usize; 8]>() as _;
    let received = unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &raw mut message,
            libc::MSG_CMSG_CLOEXEC | libc::MSG_TRUNC,
        )
    };
    let mut fds = Vec::new();
    let mut valid = true;
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
    while !header.is_null() {
        let entry = unsafe { &*header };
        let length: usize = entry.cmsg_len as _;
        let minimum = unsafe { libc::CMSG_LEN(0) as usize };
        if entry.cmsg_level != libc::SOL_SOCKET
            || entry.cmsg_type != libc::SCM_RIGHTS
            || length < minimum
            || !(length - minimum).is_multiple_of(size_of::<i32>())
        {
            valid = false;
            break;
        }
        for index in 0..(length - minimum) / size_of::<i32>() {
            let raw = unsafe {
                std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<i32>().add(index))
            };
            if raw < 0 {
                valid = false;
                break;
            }
            fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
        }
        header = unsafe { libc::CMSG_NXTHDR(&raw const message, header) };
    }
    if received <= 0
        || received as usize > reply.len()
        || !valid
        || message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || &reply[..received as usize] != b"FD\n"
        || fds.len() != 1
    {
        bail!("gateway socket broker FD packet changed");
    }
    Ok(fds.pop().expect("exactly one FD"))
}

fn sockopt_int(fd: RawFd, level: libc::c_int, option: libc::c_int) -> Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, level, option, (&raw mut value).cast(), &raw mut len) } != 0
        || len as usize != size_of::<libc::c_int>()
    {
        bail!("gateway broker FD socket option unavailable");
    }
    Ok(value)
}

fn verify_fd(fd: &OwnedFd, request: Request) -> Result<()> {
    let transport = match request {
        Request::Listener { transport, .. } => transport,
        Request::Reply { .. } => Transport::Udp,
    };
    if sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_DOMAIN)? != libc::AF_INET
        || sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_TYPE)? != transport.sock_type()
        || sockopt_int(fd.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT)? != 1
    {
        bail!("gateway broker returned nontransparent or wrong-family FD");
    }
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    let descriptor_flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || flags & libc::O_NONBLOCK == 0
        || descriptor_flags < 0
        || descriptor_flags & libc::FD_CLOEXEC == 0
    {
        bail!("gateway broker FD is blocking or inheritable");
    }
    let listening = sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ACCEPTCONN)?;
    let expected_listening = if matches!(
        request,
        Request::Listener {
            transport: Transport::Tcp,
            ..
        }
    ) {
        1
    } else {
        0
    };
    if listening != expected_listening {
        bail!("gateway broker FD listener state changed");
    }
    if matches!(
        request,
        Request::Listener {
            transport: Transport::Udp,
            ..
        }
    ) && sockopt_int(fd.as_raw_fd(), libc::SOL_IP, 20)? != 1
    {
        bail!("gateway broker UDP listener lacks original destination");
    }
    let mut local: libc::sockaddr_in = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut local).cast(), &raw mut len) } != 0
        || len as usize != size_of::<libc::sockaddr_in>()
    {
        bail!("gateway broker FD local tuple unavailable");
    }
    let local_ip = std::net::Ipv4Addr::from(u32::from_be(local.sin_addr.s_addr));
    let local_addr = SocketAddrV4::new(local_ip, u16::from_be(local.sin_port));
    let expected = match request {
        Request::Listener { listen, .. } => listen,
        Request::Reply { bind, .. } => bind,
    };
    if local_addr != expected {
        bail!("gateway broker FD local tuple changed");
    }
    if let Request::Reply { peer, .. } = request {
        let mut remote: libc::sockaddr_in = unsafe { zeroed() };
        let mut size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if unsafe { libc::getpeername(fd.as_raw_fd(), (&raw mut remote).cast(), &raw mut size) }
            != 0
            || size as usize != size_of::<libc::sockaddr_in>()
        {
            bail!("gateway broker FD peer tuple unavailable");
        }
        let remote_ip = std::net::Ipv4Addr::from(u32::from_be(remote.sin_addr.s_addr));
        if SocketAddrV4::new(remote_ip, u16::from_be(remote.sin_port)) != peer {
            bail!("gateway broker FD peer tuple changed");
        }
    }
    Ok(())
}

fn request_fd(request: Request) -> Result<OwnedFd> {
    let socket = connect()?;
    let broker = broker_peer(&socket)?;
    let bytes = serde_json::to_vec(&packet(request))?;
    if bytes.len() > 1024 {
        bail!("gateway FD broker request exceeds bound");
    }
    let sent = unsafe {
        libc::send(
            socket.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent != bytes.len() as isize {
        return Err(io::Error::last_os_error()).context("gateway FD broker request failed");
    }
    let fd = recv_one_fd(&socket)?;
    pidfd_live(&broker)?;
    verify_fd(&fd, request)?;
    Ok(fd)
}

pub(crate) async fn listener(transport: Transport, address: SocketAddr) -> Result<OwnedFd> {
    let request = Request::Listener {
        transport,
        listen: socket_address(address)?,
    };
    tokio::time::timeout(
        Duration::from_millis(750),
        tokio::task::spawn_blocking(move || request_fd(request)),
    )
    .await
    .context("gateway listener FD deadline")?
    .context("gateway listener worker")?
}

pub(crate) async fn reply(bind: SocketAddr, peer: SocketAddr) -> Result<OwnedFd> {
    let request = Request::Reply {
        bind: socket_address(bind)?,
        peer: socket_address(peer)?,
    };
    tokio::time::timeout(
        Duration::from_millis(750),
        tokio::task::spawn_blocking(move || request_fd(request)),
    )
    .await
    .context("gateway reply FD deadline")?
    .context("gateway reply worker")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_packets_bind_transport_and_numeric_tuple() {
        let tcp = Request::Listener {
            transport: Transport::Tcp,
            listen: "0.0.0.0:15080".parse().unwrap(),
        };
        assert_eq!(packet(tcp)["transport"], "tcp");
        assert_eq!(packet(tcp)["listen"]["port"], 15080);
        assert!(socket_address("[::]:15080".parse().unwrap()).is_err());
        assert!(socket_address("127.0.0.1:0".parse().unwrap()).is_err());
    }

    #[test]
    fn sibling_seqpacket_peer_and_wrong_family_fd_never_become_gateway_sockets() {
        let mut raw = [-1; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    raw.as_mut_ptr(),
                )
            },
            0
        );
        let left = unsafe { OwnedFd::from_raw_fd(raw[0]) };
        let right = unsafe { OwnedFd::from_raw_fd(raw[1]) };
        // The kernel credential gate is expected to admit a root test peer;
        // only the fixed private socket path and broker's PID1 proof make it
        // an authority. A non-root peer must fail even this first gate.
        assert_eq!(broker_peer(&left).is_ok(), unsafe { libc::geteuid() } == 0);
        let request = Request::Listener {
            transport: Transport::Tcp,
            listen: "0.0.0.0:15080".parse().unwrap(),
        };
        assert!(verify_fd(&right, request).is_err());
    }

    #[test]
    fn wrong_uid_pid_or_credential_length_never_mints_a_broker_peer() {
        let trusted = libc::ucred {
            pid: 42,
            uid: 0,
            gid: 0,
        };
        let len = size_of::<libc::ucred>() as libc::socklen_t;
        assert!(trusted_peer_credentials(&trusted, len));
        assert!(!trusted_peer_credentials(
            &libc::ucred {
                uid: 65534,
                ..trusted
            },
            len
        ));
        assert!(!trusted_peer_credentials(
            &libc::ucred { pid: 1, ..trusted },
            len
        ));
        assert!(!trusted_peer_credentials(&trusted, len - 1));
    }

    #[test]
    fn nontransparent_udp_reply_fd_is_refused_before_tuple_authority() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = match socket.local_addr().unwrap() {
            SocketAddr::V4(addr) => addr,
            _ => unreachable!(),
        };
        let fd: OwnedFd = socket.into();
        let request = Request::Reply {
            bind: local,
            peer: "127.0.0.1:53000".parse().unwrap(),
        };
        assert!(verify_fd(&fd, request).is_err());
    }
}
