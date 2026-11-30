use super::{pair, receive, Fixture, Quiet, GUARD};
use crate::{
    actors,
    lease::{self, Locks},
    state,
};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn each_missing_durable_lock_refuses_without_creating_it() {
    for path in &lease::LOCKS[1..] {
        let fixture = Fixture::new();
        fs::remove_file(fixture.path(path)).unwrap();
        assert!(Locks::acquire(&fixture.root()).is_err(), "{path}");
        assert!(!fixture.path(path).exists());
        assert_eq!(
            fs::read(fixture.path(state::GUARD)).unwrap(),
            GUARD.as_bytes()
        );
        assert!(!fixture.path(state::MANIFEST).exists());
    }
}

/// Every boot starts without the volatile mutex; the installer creates it the
/// same way. The new inode must be the one a later owner contends for.
#[test]
fn volatile_install_lock_is_created_once_and_serialises() {
    let fixture = Fixture::new();
    let path = fixture.path(lease::LOCKS[0]);
    fs::remove_file(&path).unwrap();
    let locks = Locks::acquire(&fixture.root()).unwrap();
    let meta = fs::symlink_metadata(&path).unwrap();
    assert_eq!((meta.permissions().mode() & 0o7777, meta.len()), (0o600, 0));
    assert!(Locks::acquire(&fixture.root()).is_err());
    locks.revalidate(&fixture.root()).unwrap();
    drop(locks);
    assert!(Locks::acquire(&fixture.root()).is_ok());
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/nonexistent", &path).unwrap();
    assert!(Locks::acquire(&fixture.root()).is_err());
}

#[test]
fn each_busy_lock_refuses_and_releases_preceding_locks() {
    for path in lease::LOCKS {
        let fixture = Fixture::new();
        let file = fixture.root().open(path).unwrap();
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(Locks::acquire(&fixture.root()).is_err(), "{path}");
        drop(file);
        assert!(Locks::acquire(&fixture.root()).is_ok());
    }
}

#[test]
fn a_brief_guard_holder_is_waited_out() {
    let fixture = Fixture::new();
    let file = fixture.root().open(lease::LOCKS[1]).unwrap();
    assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) }, 0);
    let holder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        drop(file);
    });
    assert!(Locks::acquire(&fixture.root()).is_ok());
    holder.join().unwrap();
}

#[test]
fn each_replaced_lock_and_unsafe_mode_refuses() {
    for path in lease::LOCKS {
        let fixture = Fixture::new();
        let locks = Locks::acquire(&fixture.root()).unwrap();
        fs::rename(fixture.path(path), fixture.path(&format!("{path}.old"))).unwrap();
        fixture.put(path, b"");
        assert!(locks.revalidate(&fixture.root()).is_err());
        drop(locks);
        fs::set_permissions(fixture.path(path), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Locks::acquire(&fixture.root()).is_err());
    }
}

/// The name may point to another inode that some other owner holds: the
/// contention probe alone would then succeed against the wrong lock.
#[test]
fn a_replaced_lock_held_by_another_owner_refuses() {
    for path in lease::LOCKS {
        let fixture = Fixture::new();
        let locks = Locks::acquire(&fixture.root()).unwrap();
        fs::rename(fixture.path(path), fixture.path(&format!("{path}.old"))).unwrap();
        fixture.put(path, b"");
        let other = fixture.root().open(path).unwrap();
        assert_eq!(
            unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(locks.revalidate(&fixture.root()).is_err(), "{path}");
    }
}

/// The inode is still the named one, but a duplicate of the descriptor gave
/// the lock up: identity alone would accept an unlocked name.
#[test]
fn a_lock_released_through_its_own_descriptor_refuses() {
    for index in 0..lease::LOCKS.len() {
        let fixture = Fixture::new();
        let locks = Locks::acquire(&fixture.root()).unwrap();
        let raw = locks.raw_fds()[index];
        assert_eq!(unsafe { libc::flock(raw, libc::LOCK_UN) }, 0);
        assert!(locks.revalidate(&fixture.root()).is_err(), "{index}");
    }
}

/// A file that wins the creation race is opened as a stranger, never adopted:
/// its wrong mode must refuse instead of being repaired by the creator.
#[test]
fn a_racing_foreign_file_is_never_adopted() {
    let fixture = Fixture::new();
    let name = fixture.path(lease::LOCKS[0]);
    let spare = fixture.path(&format!("{}.spare", lease::LOCKS[0]));
    fs::remove_file(&name).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let racer = std::thread::spawn({
        let (name, spare, stop) = (name.clone(), spare.clone(), stop.clone());
        move || {
            while !stop.load(Ordering::Relaxed) {
                fs::write(&spare, b"foreign").unwrap();
                fs::set_permissions(&spare, fs::Permissions::from_mode(0o644)).unwrap();
                fs::rename(&spare, &name).unwrap();
                let _ = fs::remove_file(&name);
            }
        }
    });
    let mut created = 0;
    let mut adopted = 0;
    for _ in 0..40_000 {
        if let Ok(file) = lease::volatile(&fixture.root(), lease::LOCKS[0]) {
            created += 1;
            adopted += usize::from(file.metadata().unwrap().len() != 0);
        }
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();
    assert!(created > 0);
    assert_eq!(adopted, 0);
}

#[test]
fn received_ofds_retain_all_locks_after_sender_exit() {
    let fixture = Fixture::new();
    let (sender, receiver) = pair();
    let locks = Locks::acquire(&fixture.root()).unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let status = if locks.send(&sender).is_ok() { 0 } else { 1 };
        unsafe { libc::_exit(status) };
    }
    drop(locks);
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0);
    let (protocol, received) = receive(&receiver);
    assert_eq!(protocol, crate::PROTOCOL.as_bytes());
    assert!(Locks::acquire(&fixture.root()).is_err());
    for (fd, path) in received.iter().zip(lease::LOCKS) {
        let named = fixture.root().open(path).unwrap();
        let mut meta: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut meta) }, 0);
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            (meta.st_dev, meta.st_ino),
            (
                named.metadata().unwrap().dev(),
                named.metadata().unwrap().ino()
            )
        );
        assert_ne!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
    drop(received);
    assert!(Locks::acquire(&fixture.root()).is_ok());
}

#[test]
fn closed_receiver_refuses_and_no_lease_survives() {
    let fixture = Fixture::new();
    let (sender, receiver) = pair();
    drop(receiver);
    assert!(crate::admit_with(&fixture.root(), &mut Quiet, &sender).is_err());
    assert!(Locks::acquire(&fixture.root()).is_ok());
}

struct Mutate<'a> {
    fixture: &'a Fixture,
    call: usize,
    at: usize,
    target: &'a str,
}
impl actors::Observer for Mutate<'_> {
    fn run(&mut self, args: &[&str]) -> io::Result<String> {
        self.call += 1;
        if self.call == self.at {
            if self.target == state::GUARD {
                fs::remove_file(self.fixture.path(self.target)).unwrap();
            } else {
                self.fixture.put(self.target, b"pending");
            }
        }
        actors::Observer::run(&mut Quiet, args)
    }
}

#[test]
fn authority_appearance_or_guard_loss_during_every_observation_refuses() {
    // list-units, one show for the services, one for the timers and
    // list-jobs (0cce4b944 batched the twelve fixed observations).
    let fixture = Fixture::new();
    let (sender, _receiver) = pair();
    let mut counted = Mutate {
        fixture: &fixture,
        call: 0,
        at: 0,
        target: state::GUARD,
    };
    assert!(crate::admit_with(&fixture.root(), &mut counted, &sender).is_ok());
    assert_eq!(counted.call, 4);
    drop(sender);
    for at in 1..=4 {
        for target in [state::GUARD, state::AUTO_PATHS[3], state::AUTO_PATHS[9]] {
            let fixture = Fixture::new();
            let (sender, receiver) = pair();
            let mut observer = Mutate {
                fixture: &fixture,
                call: 0,
                at,
                target,
            };
            assert!(
                crate::admit_with(&fixture.root(), &mut observer, &sender).is_err(),
                "{at} {target}"
            );
            assert!(Locks::acquire(&fixture.root()).is_ok());
            let mut byte = [0u8];
            assert_eq!(
                unsafe {
                    libc::recv(
                        receiver.as_raw_fd(),
                        byte.as_mut_ptr().cast(),
                        1,
                        libc::MSG_DONTWAIT,
                    )
                },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EAGAIN)
            );
        }
    }
}

#[test]
fn complete_admission_transfers_a_lease_and_does_not_change_guard() {
    let fixture = Fixture::new();
    let (sender, receiver) = pair();
    crate::admit_with(&fixture.root(), &mut Quiet, &sender).unwrap();
    let (protocol, locks) = receive(&receiver);
    assert_eq!(protocol, crate::PROTOCOL.as_bytes());
    assert_eq!(
        fs::read(fixture.path(state::GUARD)).unwrap(),
        GUARD.as_bytes()
    );
    assert!(Locks::acquire(&fixture.root()).is_err());
    drop(locks);
    assert!(Locks::acquire(&fixture.root()).is_ok());
}

#[test]
fn production_entry_refuses_nonroot_or_invalid_channel() {
    assert!(crate::admit(-1).is_err());
    let (sender, _receiver) = pair();
    if unsafe { libc::geteuid() } != 0 {
        assert!(lease::channel(sender.as_raw_fd()).is_err());
    }
    assert!(lease::channel(0).is_err());
    let file = tempfile::tempfile().unwrap();
    assert!(lease::channel(file.as_raw_fd()).is_err());
}

#[test]
fn connected_wrong_socket_types_refuse_before_peer_authority() {
    for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
        let mut raw = [-1; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    kind | libc::SOCK_CLOEXEC,
                    0,
                    raw.as_mut_ptr(),
                )
            },
            0
        );
        let first = unsafe { OwnedFd::from_raw_fd(raw[0]) };
        let second = unsafe { OwnedFd::from_raw_fd(raw[1]) };
        assert!(lease::channel(first.as_raw_fd()).is_err());
        drop(second);
    }
}

#[test]
fn received_lock_descriptors_close_on_exec() {
    let fixture = Fixture::new();
    let (sender, receiver) = pair();
    let locks = Locks::acquire(&fixture.root()).unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let exit = if locks.send(&sender).is_ok() { 0 } else { 2 };
        unsafe { libc::_exit(exit) };
    }
    drop(locks);
    drop(sender);
    let mut sender_status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut sender_status, 0) }, pid);
    assert_eq!(sender_status, 0);
    let (_, received) = receive(&receiver);
    let descriptors = received
        .iter()
        .map(|fd| {
            let mut meta: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut meta) }, 0);
            format!("{}:{}:{}", fd.as_raw_fd(), meta.st_dev, meta.st_ino)
        })
        .collect::<Vec<_>>()
        .join(",");
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::lease_tests::lease_exec_child",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("AEGIS_LEASE_EXEC_CHILD", descriptors)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output
        .stdout
        .windows(b"LEASE_EXEC_CHILD_CHECKED".len())
        .any(|part| part == b"LEASE_EXEC_CHILD_CHECKED"));
    assert!(Locks::acquire(&fixture.root()).is_err());
    drop(received);
    assert!(Locks::acquire(&fixture.root()).is_ok());
}

#[test]
fn a_suspended_receiver_holds_every_lock_until_exec() {
    let fixture = Fixture::new();
    let (sender, receiver) = pair();
    let locks = Locks::acquire(&fixture.root()).unwrap();
    locks.send(&sender).unwrap();
    drop(locks);
    let (_, received) = receive(&receiver);
    drop(sender);
    drop(receiver);
    let program = c"/usr/bin/true";
    let arguments = [program.as_ptr(), std::ptr::null()];
    let environment = [std::ptr::null()];
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            libc::raise(libc::SIGSTOP);
            libc::execve(program.as_ptr(), arguments.as_ptr(), environment.as_ptr());
            libc::_exit(90);
        }
    }
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) },
        pid
    );
    assert_eq!(status & 0xff, 0x7f);
    drop(received);
    for path in lease::LOCKS {
        let independent = fixture.root().open(path).unwrap();
        assert_eq!(
            unsafe { libc::flock(independent.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1,
            "{path}"
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EWOULDBLOCK)
        );
    }
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0);
    assert!(Locks::acquire(&fixture.root()).is_ok());
}

#[test]
fn lease_exec_child() {
    let Ok(descriptors) = std::env::var("AEGIS_LEASE_EXEC_CHILD") else {
        return;
    };
    for text in descriptors.split(',') {
        let parts = text.split(':').collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        let fd = parts[0].parse::<i32>().unwrap();
        let expected = (
            parts[1].parse::<u64>().unwrap(),
            parts[2].parse::<u64>().unwrap(),
        );
        let mut meta: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut meta) } == 0 {
            assert_ne!((meta.st_dev as u64, meta.st_ino as u64), expected);
        } else {
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        }
    }
    println!("LEASE_EXEC_CHILD_CHECKED");
}

#[test]
fn receiver_death_releases_all_transferred_locks() {
    let fixture = Fixture::new();
    let (sender, receiver) = pair();
    let (mut parent, mut child) = UnixStream::pair().unwrap();
    parent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    child
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let locks = Locks::acquire(&fixture.root()).unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        drop(parent);
        drop(sender);
        drop(locks);
        let (protocol, received) = receive(&receiver);
        if protocol != crate::PROTOCOL.as_bytes() || received.len() != 3 {
            unsafe { libc::_exit(2) };
        }
        child.write_all(&[1]).unwrap();
        let mut release = [0];
        child.read_exact(&mut release).unwrap();
        drop(received);
        unsafe { libc::_exit(0) };
    }
    drop(child);
    drop(receiver);
    locks.send(&sender).unwrap();
    drop(locks);
    drop(sender);
    let mut ready = [0];
    parent.read_exact(&mut ready).unwrap();
    assert!(Locks::acquire(&fixture.root()).is_err());
    parent.write_all(&[1]).unwrap();
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0);
    assert!(Locks::acquire(&fixture.root()).is_ok());
}
