//! Process-wide hook the Android shell installs while a VpnService owns the tun.
//!
//! Carrier dials call [`protect_raw_fd`] after `socket` and before `connect`
//! or the first datagram. With no hook installed (enrollment, before the VPN
//! exists) the dial proceeds: nothing is capturing the socket yet. Once the
//! hook is installed, a refusal fails the dial closed instead of looping the
//! packet back into the tun.

use std::sync::atomic::{AtomicUsize, Ordering};

type ProtectFn = fn(i32) -> bool;

static PROTECT: AtomicUsize = AtomicUsize::new(0);

pub fn install(protect: ProtectFn) {
    PROTECT.store(protect as usize, Ordering::Release);
}

pub fn clear() {
    PROTECT.store(0, Ordering::Release);
}

pub fn protect_raw_fd(fd: i32) -> bool {
    let raw = PROTECT.load(Ordering::Acquire);
    if raw == 0 {
        return true;
    }
    let protect: ProtectFn = unsafe { std::mem::transmute(raw) };
    protect(fd)
}

/// The fleet and legacy Android carriers use the same pre-connect guard.
/// No hook means the VPN has not captured traffic yet (e.g. enrollment).
pub(crate) fn new_socket(
    peer: std::net::SocketAddr,
    datagram: bool,
) -> std::io::Result<socket2::Socket> {
    struct Protector;
    impl crate::own_fleet::android::SocketProtector for Protector {
        fn protect(&self, socket: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
            use std::os::fd::AsRawFd;
            if protect_raw_fd(socket.as_raw_fd()) {
                Ok(())
            } else {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }
    }
    crate::own_fleet::android::new_socket(peer, datagram, &Protector)
}
