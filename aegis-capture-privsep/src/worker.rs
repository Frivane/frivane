//! Worker side: obtain the owner's TUN descriptor or one original destination.
//!
//! Before connecting, the worker (never root) admits the runtime directory,
//! the generation file and the socket by `lstat` custody bound to its own
//! group; after connecting it re-checks the socket inode, requires a root
//! peer and holds that peer's pidfd through the exchange.

use crate::fdpass;
use crate::handoff;
use crate::linux::{self, PidFd};
use crate::peer::peer_credentials;
use crate::policy::{self, NodeMeta, PolicyError};
use crate::wire::{Grant, IfName, OriginQuery, Request, MAX_REPLY_LEN};
use crate::{GENERATION_FILE, GRANT_SOCKET, GRANT_SOCKET_ENV, RUNTIME_DIR};
use std::fs;
use std::io::{self, Read};
use std::mem::{size_of, zeroed};
use std::net::{Ipv6Addr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const SESSION_TIMEOUT_SECS: libc::time_t = 2;

/// Liveness of the owner that granted the capture descriptor.
pub struct HelperLiveness(PidFd);

impl HelperLiveness {
    pub fn alive(&self) -> bool {
        self.0.alive()
    }
}

pub struct WorkerGrant {
    pub tun: OwnedFd,
    pub grant: Grant,
    pub helper: HelperLiveness,
}

/// `AEGIS_CAPTURE_GRANT_SOCKET`: absent (legacy in-process TUN) or the fixed path.
pub fn grant_socket_from_env() -> Result<Option<PathBuf>, String> {
    policy::admit_grant_socket_setting(std::env::var_os(GRANT_SOCKET_ENV).as_deref())
        .map_err(|error| error.to_string())
}

struct Session {
    socket: OwnedFd,
    helper: PidFd,
    generation: u64,
}

fn lstat(path: &str) -> Result<NodeMeta, String> {
    fs::symlink_metadata(path)
        .map(|metadata| NodeMeta::from_metadata(&metadata))
        .map_err(|error| format!("{path}: {error}"))
}

fn read_generation(gid: u32) -> Result<u64, String> {
    policy::admit_generation_file(&lstat(GENERATION_FILE)?, gid)
        .map_err(|error| error.to_string())?;
    let mut bytes = Vec::with_capacity(18);
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(GENERATION_FILE)
        .and_then(|file| file.take(18).read_to_end(&mut bytes))
        .map_err(|error| format!("{GENERATION_FILE}: {error}"))?;
    policy::parse_generation(&bytes).map_err(|error| error.to_string())
}

fn connect(path: &Path, gid: u32) -> Result<OwnedFd, String> {
    let before = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    policy::admit_grant_socket(&NodeMeta::from_metadata(&before), gid)
        .map_err(|error| error.to_string())?;
    // SAFETY: socket() returns a new descriptor or -1.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    // SAFETY: raw is a fresh descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval {
        tv_sec: SESSION_TIMEOUT_SECS,
        tv_usec: 0,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: timeout is a valid timeval for the given length.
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
            return Err(io::Error::last_os_error().to_string());
        }
    }
    // SAFETY: sockaddr_un is plain data.
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = GRANT_SOCKET.as_bytes();
    if bytes.len() >= address.sun_path.len() {
        return Err("grant socket path exceeds the kernel limit".to_owned());
    }
    for (target, source) in address.sun_path.iter_mut().zip(bytes) {
        *target = *source as libc::c_char;
    }
    let length = (size_of::<libc::sa_family_t>() + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: address is a valid sockaddr_un of `length` bytes.
    if unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), length) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let after = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err("grant socket replaced during connect".to_owned());
    }
    Ok(socket)
}

fn open_session(path: &Path) -> Result<Session, String> {
    if path != Path::new(GRANT_SOCKET) {
        return Err(PolicyError::GrantSocket.to_string());
    }
    // SAFETY: plain identity queries.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 || gid == 0 {
        return Err("the privilege-separated worker must not run as root".to_owned());
    }
    policy::admit_runtime_dir(&lstat(RUNTIME_DIR)?, gid).map_err(|error| error.to_string())?;
    let generation = read_generation(gid)?;
    let socket = connect(path, gid)?;
    let peer = peer_credentials(socket.as_fd()).map_err(|error| error.to_string())?;
    policy::admit_helper_peer(&peer).map_err(|error| error.to_string())?;
    let helper = PidFd::open(peer.pid).map_err(|error| error.to_string())?;
    if !helper.alive() {
        return Err(PolicyError::HelperExited.to_string());
    }
    Ok(Session {
        socket,
        helper,
        generation,
    })
}

fn verify_tun(descriptor: &OwnedFd, grant: &Grant) -> Result<(), PolicyError> {
    let (name, flags) =
        linux::tun_identity(descriptor.as_fd()).map_err(|_| PolicyError::TunIdentity)?;
    policy::admit_tun_identity(&name, flags, &grant.ifname)?;
    if linux::interface_index(&grant.ifname).ok() != Some(grant.ifindex)
        || !linux::descriptor_flags_admit(descriptor.as_fd())
    {
        return Err(PolicyError::TunIdentity);
    }
    Ok(())
}

/// Obtain the owner's TUN descriptor. `required` are the IPv6 relay endpoints
/// this worker may dial; each must be pinned off the capture by the owner.
pub fn request_tun_grant(
    socket: &Path,
    ifname: &str,
    required: &[Ipv6Addr],
) -> Result<WorkerGrant, String> {
    let ifname = IfName::new(ifname).map_err(|error| error.to_string())?;
    let session = open_session(socket)?;
    let request = Request {
        generation: session.generation,
        ifname: ifname.clone(),
    };
    fdpass::send(session.socket.as_fd(), &request.encode(), None)
        .map_err(|error| error.to_string())?;
    let received = fdpass::receive(session.socket.as_fd(), MAX_REPLY_LEN + 1)
        .map_err(|error| error.to_string())?;
    let helper = &session.helper;
    let (tun, grant) = handoff::finish_grant(
        received,
        session.generation,
        &ifname,
        required,
        || helper.alive(),
        verify_tun,
    )
    .map_err(|error| error.to_string())?;
    Ok(WorkerGrant {
        tun,
        grant,
        helper: HelperLiveness(session.helper),
    })
}

/// Ask the owner for the conntrack original destination of one REDIRECTed
/// IPv4 UDP flow keyed by the application's source address.
pub fn query_origin_v4(socket: &Path, peer: SocketAddrV4) -> Result<Option<SocketAddrV4>, String> {
    let session = open_session(socket)?;
    let query = OriginQuery {
        generation: session.generation,
        peer,
    };
    fdpass::send(session.socket.as_fd(), &query.encode(), None)
        .map_err(|error| error.to_string())?;
    let received = fdpass::receive(session.socket.as_fd(), MAX_REPLY_LEN + 1)
        .map_err(|error| error.to_string())?;
    handoff::finish_origin(received, || session.helper.alive()).map_err(|error| error.to_string())
}
