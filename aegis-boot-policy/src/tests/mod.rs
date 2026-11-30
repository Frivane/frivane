use crate::{actors, files::Root, lease, state};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;

mod actor_tests;
mod guard_tests;
mod lease_tests;
mod state_tests;

const GUARD: &str = "schema=aegis_device_guard_v2\narmed=1\nservice=aegis-client.service\nuplink=eth0\nmanager=systemd-networkd.service\ncapture_interface=aegis-tun0\nmanagement_address_policy=current_local\nmanagement_ports=22\ndhcp4=1\ndhcp6=0\ninitramfs_network=absent_verified\n";

struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new() -> Self {
        let value = Self(tempfile::tempdir().unwrap());
        value.put(state::GUARD, GUARD.as_bytes());
        for path in lease::LOCKS {
            value.put(path, b"");
        }
        value
    }
    fn path(&self, logical: &str) -> std::path::PathBuf {
        self.0.path().join(&logical[1..])
    }
    fn root(&self) -> Root {
        Root::fixture(self.0.path())
    }
    fn put(&self, logical: &str, raw: &[u8]) {
        let path = self.path(logical);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, raw).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn pair() -> (OwnedFd, OwnedFd) {
    let mut fds: [RawFd; 2] = [-1; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        },
        0
    );
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn quiet(unit: &str) -> String {
    let mut value = format!("Id={unit}\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n");
    if !unit.ends_with(".timer") {
        value.push_str("MainPID=0\nControlPID=0\nControlGroup=\nNFileDescriptorStore=0\n");
    }
    value
}

struct Quiet;
impl actors::Observer for Quiet {
    fn run(&mut self, args: &[&str]) -> io::Result<String> {
        if args[0] == "show" {
            actors::quiet_show(args, None)
        } else {
            Ok(String::new())
        }
    }
}

fn receive(socket: &OwnedFd) -> (Vec<u8>, Vec<OwnedFd>) {
    let mut bytes = [0u8; 128];
    let mut control = [0usize; 32];
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control);
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
    assert!(count >= 0, "{}", io::Error::last_os_error());
    assert_eq!(message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC), 0);
    let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    assert!(!header.is_null());
    let mut fds = Vec::new();
    unsafe {
        assert_eq!((*header).cmsg_level, libc::SOL_SOCKET);
        assert_eq!((*header).cmsg_type, libc::SCM_RIGHTS);
        assert_eq!((*header).cmsg_len, libc::CMSG_LEN(12) as usize);
        assert!(libc::CMSG_NXTHDR(&message, header).is_null());
        for index in 0..3 {
            fds.push(OwnedFd::from_raw_fd(
                libc::CMSG_DATA(header).cast::<RawFd>().add(index).read(),
            ));
        }
    }
    (bytes[..count as usize].to_vec(), fds)
}
