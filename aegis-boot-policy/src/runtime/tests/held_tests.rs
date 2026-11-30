use super::*;
use crate::{actors::Observer, lease::Locks};
use std::fs;
use std::os::fd::{FromRawFd, OwnedFd};

struct Held {
    locks: Locks,
    state: File,
}

impl Held {
    fn acquire(fixture: &Fixture) -> Self {
        let state = fixture.root().open(state::GUARD).unwrap();
        let locks = Locks::acquire(&fixture.root()).unwrap();
        Self { locks, state }
    }

    fn raw_fds(&self) -> [RawFd; 4] {
        let [install, guard, initrd] = self.locks.raw_fds();
        [install, guard, initrd, self.state.as_raw_fd()]
    }

    fn revalidate(&self, root: &Root) -> stdio::Result<()> {
        self.locks.revalidate(root)
    }
}

const GUARD: &str = "schema=aegis_device_guard_v2\narmed=1\nservice=aegis-client.service\nuplink=eth0\nmanager=systemd-networkd.service\ncapture_interface=aegis-tun0\nmanagement_address_policy=current_local\nmanagement_ports=22\ndhcp4=1\ndhcp6=0\ninitramfs_network=absent_verified\n";

pub(super) struct Quiet;

impl Observer for Quiet {
    fn run(&mut self, arguments: &[&str]) -> stdio::Result<String> {
        if arguments[0] != "show" {
            return Ok(String::new());
        }
        crate::actors::quiet_show(arguments, None)
    }
}

pub(in crate::runtime) fn ready() -> Fixture {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    fixture.provision(&source, &hash(&source).unwrap()).unwrap();
    fixture.put(state::GUARD, GUARD.as_bytes(), 0o600);
    for path in &crate::lease::LOCKS[..2] {
        fixture.put(path, b"", 0o600);
    }
    fixture
}

#[test]
fn inherited_ofds_are_rechecked_without_releasing_them() {
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    let token = held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), None).unwrap();
    assert_eq!(token.len(), 64);
    assert_eq!(
        held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), Some(&token)).unwrap(),
        token
    );
    locks.revalidate(&fixture.root()).unwrap();
}

#[test]
fn wrong_order_wrong_token_and_non_lock_fd_refuse() {
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    let [install, guard, initrd, state] = locks.raw_fds();
    let token = held::recheck_with(
        &fixture.root(),
        &mut Quiet,
        [install, guard, initrd, state],
        None,
    )
    .unwrap();
    assert!(held::recheck_with(
        &fixture.root(),
        &mut Quiet,
        [guard, install, initrd, state],
        None
    )
    .is_err());
    assert!(held::recheck_with(
        &fixture.root(),
        &mut Quiet,
        [install, guard, initrd, state],
        Some(&"0".repeat(64))
    )
    .is_err());
    assert!(held::recheck_with(
        &fixture.root(),
        &mut Quiet,
        [install, guard, initrd, state],
        Some(&token.to_uppercase())
    )
    .is_err());
    let unlocked = fixture.root().open(crate::lease::LOCKS[0]).unwrap();
    assert!(held::recheck_with(
        &fixture.root(),
        &mut Quiet,
        [unlocked.as_raw_fd(), guard, initrd, state],
        None
    )
    .is_err());
}

#[test]
fn replaced_lock_or_guard_refuses_before_inverse() {
    for path in crate::lease::LOCKS {
        let fixture = ready();
        let locks = Held::acquire(&fixture);
        fixture.put(path, b"", 0o600);
        assert!(
            held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), None).is_err(),
            "{path}"
        );
    }
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    let token = held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), None).unwrap();
    fixture.put(state::GUARD, GUARD.as_bytes(), 0o600);
    assert!(
        held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), Some(&token)).is_err()
    );
}

#[test]
fn new_role_or_invalid_owner_refuses_before_inverse() {
    for role in [
        state::AUTO_PATHS[0],
        state::AUTO_PATHS[1],
        state::AUTO_PATHS[2],
    ] {
        let fixture = ready();
        let locks = Held::acquire(&fixture);
        fixture.put(role, b"new role", 0o600);
        assert!(
            held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), None).is_err(),
            "{role}"
        );
    }
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    owner["removal_runtime"]["owner_binding_sha256"] = "0".repeat(64).into();
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    assert!(held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), None).is_err());
}

#[test]
fn an_owner_phase_change_keeps_the_lease_token() {
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    let token = held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), None).unwrap();
    let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    owner["phase"] = "uninstalling".into();
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    assert_eq!(
        held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), Some(&token)).unwrap(),
        token
    );
}

#[test]
fn a_live_actor_refuses_while_leases_remain_held() {
    struct Live;
    impl Observer for Live {
        fn run(&mut self, arguments: &[&str]) -> stdio::Result<String> {
            if arguments[0] != "show" {
                return Ok(String::new());
            }
            let live = crate::actors::show_units(arguments)
                .contains(&crate::actors::AUTO_UNITS[0])
                .then_some(crate::actors::AUTO_UNITS[0]);
            crate::actors::quiet_show(arguments, live)
        }
    }
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    assert!(held::recheck_with(&fixture.root(), &mut Live, locks.raw_fds(), None).is_err());
}

#[test]
fn bound_packet_carries_the_initial_guard_and_lock_generation() {
    let fixture = ready();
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
    let sender = unsafe { OwnedFd::from_raw_fd(raw[0]) };
    let receiver = unsafe { OwnedFd::from_raw_fd(raw[1]) };
    let held = Held::acquire(&fixture);
    let expected = held::recheck_with(&fixture.root(), &mut Quiet, held.raw_fds(), None).unwrap();
    held.locks
        .send_bound(&sender, &expected, &held.state)
        .unwrap();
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
    let length =
        unsafe { libc::recvmsg(receiver.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
    assert!(length > 0);
    assert_eq!(message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC), 0);
    let packet = std::str::from_utf8(&bytes[..length as usize]).unwrap();
    let token = packet
        .strip_prefix(&format!("{}\n", crate::PROTOCOL))
        .unwrap();
    assert_eq!(token.len(), 64);
    let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    assert!(!header.is_null());
    let received = unsafe {
        assert_eq!((*header).cmsg_level, libc::SOL_SOCKET);
        assert_eq!((*header).cmsg_type, libc::SCM_RIGHTS);
        assert_eq!((*header).cmsg_len, libc::CMSG_LEN(16) as usize);
        std::array::from_fn::<OwnedFd, 4, _>(|index| {
            OwnedFd::from_raw_fd(libc::CMSG_DATA(header).cast::<i32>().add(index).read())
        })
    };
    let fds = received.each_ref().map(AsRawFd::as_raw_fd);
    drop(sender);
    drop(held);
    assert_eq!(
        held::recheck_with(&fixture.root(), &mut Quiet, fds, Some(token)).unwrap(),
        token
    );
    fixture.put(state::GUARD, GUARD.as_bytes(), 0o600);
    assert!(held::recheck_with(&fixture.root(), &mut Quiet, fds, Some(token)).is_err());
}

#[test]
fn changed_guard_bytes_on_the_same_inode_refuse() {
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    let token = held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), None).unwrap();
    fs::write(
        fixture.path(state::GUARD),
        GUARD.replace("dhcp4=1", "dhcp4=0"),
    )
    .unwrap();
    assert!(
        held::recheck_with(&fixture.root(), &mut Quiet, locks.raw_fds(), Some(&token)).is_err()
    );
}

#[test]
fn owner_mutation_during_actor_observation_refuses() {
    struct Change<'a> {
        fixture: &'a Fixture,
        changed: bool,
    }
    impl Observer for Change<'_> {
        fn run(&mut self, arguments: &[&str]) -> stdio::Result<String> {
            if !self.changed {
                let mut owner: serde_json::Value =
                    serde_json::from_slice(&self.fixture.owner_raw()).unwrap();
                owner["phase"] = "uninstalling".into();
                self.fixture
                    .put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
                self.changed = true;
            }
            Quiet.run(arguments)
        }
    }
    let fixture = ready();
    let locks = Held::acquire(&fixture);
    let mut observer = Change {
        fixture: &fixture,
        changed: false,
    };
    assert!(held::recheck_with(&fixture.root(), &mut observer, locks.raw_fds(), None).is_err());
    assert!(observer.changed);
}

#[test]
fn role_mutation_during_actor_observation_refuses() {
    struct Change<'a>(&'a Fixture, &'a str, &'a [u8], bool);
    impl Observer for Change<'_> {
        fn run(&mut self, arguments: &[&str]) -> stdio::Result<String> {
            if !std::mem::replace(&mut self.3, true) {
                self.0.put(self.1, self.2, 0o600);
            }
            Quiet.run(arguments)
        }
    }
    let split = format!("{}.auto-lease-split", state::GUARD);
    let pending = "/var/lib/aegis-install/client/auto-stop-intent.json";
    let marker = b"capture-recovery-in-progress-v1\n".as_slice();
    for (path, raw) in [(pending, b"{}".as_slice()), (split.as_str(), marker)] {
        let fixture = ready();
        let locks = Held::acquire(&fixture);
        let mut observer = Change(&fixture, path, raw, false);
        assert!(
            held::recheck_with(&fixture.root(), &mut observer, locks.raw_fds(), None).is_err(),
            "{path}"
        );
        assert!(observer.3);
    }
}
