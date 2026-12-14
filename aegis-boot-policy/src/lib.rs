//! Read-only admission. Only the returned original lock OFDs authorize inverse.
//! This crate never releases the network guard or creates a transaction file.

#[cfg(target_os = "linux")]
mod actors;
#[cfg(target_os = "linux")]
mod files;
#[cfg(target_os = "linux")]
mod guard;
#[cfg(target_os = "linux")]
mod inherited;
#[cfg(target_os = "linux")]
mod lease;
mod lexical;
#[cfg(target_os = "linux")]
pub mod linux_fs;
#[cfg(target_os = "linux")]
mod profile;
#[cfg(target_os = "linux")]
pub mod runtime;
#[cfg(not(target_os = "linux"))]
#[path = "runtime/unsupported.rs"]
pub mod runtime;
#[cfg(target_os = "linux")]
mod state;

#[cfg(target_os = "linux")]
pub mod classic_editions;
pub mod cloud_inert;
pub mod debian13;

/// Trusted root-owned paths and the guard state contract for the removal barrier.
#[cfg(target_os = "linux")]
pub mod custody {
    pub use crate::files::{openat, Root};
    pub use crate::guard::parse as guard_armed;
}

pub const PROTOCOL: &str = "aegis-boot-policy-removal-v1";
pub const RUNTIME_PROTOCOL: &str = "aegis-boot-policy-runtime-v1";

/// Transfer InstallLock, guard flock and initrd flock in that order over an
/// inherited, connected AF_UNIX SOCK_SEQPACKET socket. No status-only permit.
#[cfg(target_os = "linux")]
pub fn admit(channel_fd: i32) -> std::io::Result<()> {
    use actors::Systemd;
    need(unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0)?;
    let channel = lease::channel(channel_fd)?;
    let root = files::Root::system()?;
    admit_with(&root, &mut Systemd::new(), &channel)
}

#[cfg(target_os = "linux")]
fn admit_with(
    root: &files::Root,
    observer: &mut impl actors::Observer,
    channel: &std::os::fd::OwnedFd,
) -> std::io::Result<()> {
    let locks = lease::Locks::acquire(root)?;
    let before = state::snapshot(root)?;
    actors::observe(observer)?;
    need(state::snapshot(root)? == before)?;
    locks.revalidate(root)?;
    locks.send(channel)
}

#[cfg(not(target_os = "linux"))]
pub fn admit(_: i32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "boot policy removal admission requires Linux",
    ))
}

#[cfg(target_os = "linux")]
fn need(value: bool) -> std::io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(refused())
    }
}

#[cfg(target_os = "linux")]
fn refused() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "boot policy removal admission refused; protection retained",
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
