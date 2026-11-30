use super::{held_tests, *};
use crate::lease::{Locks, LOCKS};
use std::fs::OpenOptions;

#[test]
fn each_original_install_access_mode_is_adopted_without_reopening_its_ofd() {
    for (read, write) in [(true, false), (false, true), (true, true)] {
        let fixture = held_tests::ready();
        let original = OpenOptions::new()
            .read(read)
            .write(write)
            .open(fixture.path(LOCKS[0]))
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(original.as_raw_fd(), libc::LOCK_EX) },
            0
        );
        let locks =
            Locks::acquire_with_install(&fixture.root(), Some(original.as_raw_fd())).unwrap();
        drop(original);
        let guard = fixture.root().open(state::GUARD).unwrap();
        let [install, guard_lock, initrd] = locks.raw_fds();
        held::recheck_with(
            &fixture.root(),
            &mut held_tests::Quiet,
            [install, guard_lock, initrd, guard.as_raw_fd()],
            None,
        )
        .unwrap();
        locks.revalidate(&fixture.root()).unwrap();
    }
}

#[test]
fn unlocked_and_shared_install_ofds_never_gain_exclusive_authority() {
    for shared in [false, true] {
        let fixture = held_tests::ready();
        let file = fixture.root().open(LOCKS[0]).unwrap();
        if shared {
            assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) }, 0);
        }
        assert!(Locks::acquire_with_install(&fixture.root(), Some(file.as_raw_fd())).is_err());
        if shared {
            let other = fixture.root().open(LOCKS[0]).unwrap();
            assert_eq!(
                unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) },
                0
            );
        }
    }
}

#[test]
fn an_independent_ofd_wrong_inode_and_replaced_name_refuse() {
    let fixture = held_tests::ready();
    let holder = fixture.root().open(LOCKS[0]).unwrap();
    assert_eq!(unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX) }, 0);
    let independent = fixture.root().open(LOCKS[0]).unwrap();
    assert!(Locks::acquire_with_install(&fixture.root(), Some(independent.as_raw_fd())).is_err());
    let wrong = fixture.root().open(LOCKS[1]).unwrap();
    assert!(Locks::acquire_with_install(&fixture.root(), Some(wrong.as_raw_fd())).is_err());
    fixture.put(LOCKS[0], b"", 0o600);
    assert!(Locks::acquire_with_install(&fixture.root(), Some(holder.as_raw_fd())).is_err());
}

#[test]
fn a_received_lease_downgraded_to_shared_refuses_without_upgrading_it() {
    let fixture = held_tests::ready();
    let locks = Locks::acquire(&fixture.root()).unwrap();
    let guard = fixture.root().open(state::GUARD).unwrap();
    let [install, guard_lock, initrd] = locks.raw_fds();
    assert_eq!(unsafe { libc::flock(install, libc::LOCK_SH) }, 0);
    assert!(held::recheck_with(
        &fixture.root(),
        &mut held_tests::Quiet,
        [install, guard_lock, initrd, guard.as_raw_fd()],
        None
    )
    .is_err());
    let other = fixture.root().open(LOCKS[0]).unwrap();
    assert_eq!(
        unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) },
        0
    );
}
