//! Thin Linux kernel wrappers: TUN creation/identity, pidfd liveness,
//! interface index, random generation and the peer's cgroup text.

use crate::policy::{Liveness, IFF_NO_PI, IFF_TUN};
use crate::wire::IfName;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// `include/uapi/linux/if_tun.h`: refuse an already existing interface.
const IFF_TUN_EXCL: u16 = 0x8000;
/// `_IOW('T', 202, int)`.
const TUNSETIFF: u32 = 0x4004_54ca;
/// `_IOR('T', 210, unsigned int)`.
const TUNGETIFF: u32 = 0x8004_54d2;
/// `struct ifreq` is 40 bytes on the supported 64-bit targets.
const IFREQ: usize = 40;
const MAX_CGROUP_READ: u64 = 4097;

/// Create the owned, non-persistent layer-3 TUN (no packet information).
pub fn create_tun(ifname: &IfName) -> io::Result<OwnedFd> {
    // SAFETY: a constant NUL-terminated path; the result is checked.
    let raw = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a freshly opened descriptor owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut request = [0u8; IFREQ];
    request[..16].copy_from_slice(&ifname.to_field());
    request[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL).to_ne_bytes());
    // SAFETY: TUNSETIFF reads and writes one struct ifreq in `request`.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, request.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    set_nonblocking(fd.as_fd())?;
    Ok(fd)
}

/// `TUNGETIFF`: the interface name field and flags of a TUN descriptor.
pub fn tun_identity(fd: BorrowedFd<'_>) -> io::Result<([u8; 16], u16)> {
    let mut request = [0u8; IFREQ];
    // SAFETY: TUNGETIFF writes one struct ifreq into `request`.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNGETIFF as _, request.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = [0u8; 16];
    name.copy_from_slice(&request[..16]);
    Ok((name, u16::from_ne_bytes([request[16], request[17]])))
}

pub fn set_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: fd is live; F_GETFL/F_SETFL only change status flags.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// A granted capture descriptor must be nonblocking and close-on-exec.
pub fn descriptor_flags_admit(fd: BorrowedFd<'_>) -> bool {
    // SAFETY: fd is live; these calls only read flags.
    let (status, descriptor) = unsafe {
        (
            libc::fcntl(fd.as_raw_fd(), libc::F_GETFL),
            libc::fcntl(fd.as_raw_fd(), libc::F_GETFD),
        )
    };
    status >= 0
        && status & libc::O_NONBLOCK != 0
        && descriptor >= 0
        && descriptor & libc::FD_CLOEXEC != 0
}

pub fn interface_index(ifname: &IfName) -> io::Result<u32> {
    let name = CString::new(ifname.as_str()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: name is NUL-terminated and outlives the call.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

/// A process handle that cannot be confused with a recycled PID.
pub struct PidFd(OwnedFd);

impl PidFd {
    pub fn open(pid: i32) -> io::Result<Self> {
        if pid <= 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: pidfd_open(pid, 0) returns a new descriptor or -1.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel returned a fresh descriptor owned by nothing else.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(raw as i32) }))
    }

    /// A pidfd polls readable once its process has exited.
    pub fn alive(&self) -> bool {
        let mut entry = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, zero timeout.
        unsafe { libc::poll(&raw mut entry, 1, 0) == 0 && entry.revents == 0 }
    }
}

impl Liveness for PidFd {
    fn alive(&self) -> bool {
        PidFd::alive(self)
    }
}

/// A nonzero generation from the kernel random source.
pub fn random_generation() -> io::Result<u64> {
    let mut source = File::open("/dev/urandom")?;
    for _ in 0..4 {
        let mut bytes = [0u8; 8];
        source.read_exact(&mut bytes)?;
        let value = u64::from_ne_bytes(bytes);
        if value != 0 {
            return Ok(value);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// Bounded `/proc/<pid>/cgroup` text of a peer the caller holds a pidfd for.
pub fn read_proc_cgroup(pid: i32) -> io::Result<String> {
    let mut text = String::new();
    File::open(format!("/proc/{pid}/cgroup"))?
        .take(MAX_CGROUP_READ)
        .read_to_string(&mut text)?;
    Ok(text)
}
