//! Chrome turns TCP keepalive on for desktop sockets and uses 45 seconds as
//! the idle time. Chromium's `SetTCPKeepAlive` also makes it the probe
//! interval on Linux, ChromeOS and Android (`TCP_KEEPIDLE` and
//! `TCP_KEEPINTVL`) and on Windows (`SIO_KEEPALIVE_VALS`). On Apple systems
//! it sets only the idle time (`TCP_KEEPALIVE`) and leaves the interval at
//! the OS default.
use std::io;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};

/// Idle time Chrome uses before the first TCP keepalive probe.
pub const CHROME_TCP_KEEPALIVE: Duration = Duration::from_secs(45);

/// `SO_KEEPALIVE` with Chrome's 45 second idle time and, where Chrome sets
/// it, the same probe interval. A socket that refuses the option is not used.
#[cfg(unix)]
pub fn set_chrome_tcp_keepalive<S: std::os::fd::AsFd>(socket: &S) -> io::Result<()> {
    SockRef::from(socket).set_tcp_keepalive(&chrome_tcp_keepalive())
}

/// `SO_KEEPALIVE` with Chrome's 45 second idle time and the same probe interval.
#[cfg(windows)]
pub fn set_chrome_tcp_keepalive<S: std::os::windows::io::AsSocket>(socket: &S) -> io::Result<()> {
    SockRef::from(socket).set_tcp_keepalive(&chrome_tcp_keepalive())
}

fn chrome_tcp_keepalive() -> TcpKeepalive {
    apply_interval(TcpKeepalive::new().with_time(CHROME_TCP_KEEPALIVE))
}

#[cfg(any(target_os = "android", target_os = "linux", target_os = "windows"))]
fn apply_interval(keepalive: TcpKeepalive) -> TcpKeepalive {
    keepalive.with_interval(CHROME_TCP_KEEPALIVE)
}

#[cfg(not(any(target_os = "android", target_os = "linux", target_os = "windows")))]
fn apply_interval(keepalive: TcpKeepalive) -> TcpKeepalive {
    keepalive
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn chrome_keepalive_is_enabled() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        set_chrome_tcp_keepalive(&client).unwrap();
        assert!(socket2::SockRef::from(&client).keepalive().unwrap());
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;

    fn sockopt(fd: std::os::fd::RawFd, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt level {level} name {name}");
        value
    }

    /// Chromium's `SetTCPKeepAlive` sets `TCP_KEEPIDLE` and `TCP_KEEPINTVL`
    /// on Linux, ChromeOS and Android, and only `TCP_KEEPALIVE` on Apple
    /// systems: there the probe interval stays the OS default.
    #[test]
    fn chrome_keepalive_sets_what_chrome_sets_on_this_os() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let fd = client.as_raw_fd();
        let os_interval = sockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL);
        set_chrome_tcp_keepalive(&client).unwrap();
        assert_ne!(sockopt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let idle = libc::TCP_KEEPALIVE;
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let idle = libc::TCP_KEEPIDLE;
        assert_eq!(sockopt(fd, libc::IPPROTO_TCP, idle), 45);
        let interval = sockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL);
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        assert_eq!(
            interval, os_interval,
            "Chrome leaves TCP_KEEPINTVL at the OS default on Apple systems"
        );
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        {
            let _ = os_interval;
            assert_eq!(interval, 45);
        }
    }
}
