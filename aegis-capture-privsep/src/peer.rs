//! Kernel peer credentials of a connected UNIX socket.

use crate::policy::PeerCred;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_credentials(socket: BorrowedFd<'_>) -> io::Result<PeerCred> {
    use std::mem::{size_of, zeroed};
    // SAFETY: ucred is plain data written by the kernel for the given length.
    let mut credentials: libc::ucred = unsafe { zeroed() };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: socket is live; the output pointers are valid for `length`.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != size_of::<libc::ucred>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(PeerCred {
        pid: credentials.pid,
        uid: credentials.uid,
        gid: credentials.gid,
    })
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn peer_credentials(socket: BorrowedFd<'_>) -> io::Result<PeerCred> {
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: socket is live and both outputs are writable.
    if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: pid is writable for `length` bytes.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCred { pid, uid, gid })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
pub fn peer_credentials(_socket: BorrowedFd<'_>) -> io::Result<PeerCred> {
    Err(io::ErrorKind::Unsupported.into())
}
