use super::android::{new_socket, SocketProtector};
use std::{
    cell::Cell,
    io,
    os::fd::{AsRawFd, BorrowedFd},
};

struct Protector {
    calls: Cell<usize>,
    refuse: bool,
}

impl SocketProtector for Protector {
    fn protect(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        self.calls.set(self.calls.get() + 1);
        // The socket must reach VpnService.protect before any connect/send.
        let socket = socket2::SockRef::from(&socket);
        assert!(socket.peer_addr().is_err());
        if self.refuse {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(())
        }
    }
}

#[test]
fn android_hook_protects_each_fleet_socket_before_returning_it_to_the_carrier() {
    let protector = Protector {
        calls: Cell::new(0),
        refuse: false,
    };
    for peer in ["192.0.2.1:443", "192.0.2.2:443"] {
        let socket = new_socket(peer.parse().unwrap(), false, &protector).unwrap();
        assert!(socket.as_raw_fd() >= 0);
        assert!(socket.peer_addr().is_err());
    }
    assert_eq!(protector.calls.get(), 2);
}

#[test]
fn android_protection_refusal_never_returns_a_socket_for_direct_egress() {
    let protector = Protector {
        calls: Cell::new(0),
        refuse: true,
    };
    let result = new_socket("192.0.2.1:443".parse().unwrap(), true, &protector);
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
    assert_eq!(protector.calls.get(), 1);
}
