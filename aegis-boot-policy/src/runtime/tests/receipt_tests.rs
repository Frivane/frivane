//! Exercise the installed admission entry, including ownership while an SCM
//! packet is queued and while the receiver is paused before acknowledgement.
use super::{held_tests, *};
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::mpsc;
use std::time::Duration;

fn pair() -> (OwnedFd, OwnedFd) {
    let mut descriptors = [-1; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                descriptors.as_mut_ptr(),
            )
        },
        0
    );
    unsafe {
        (
            OwnedFd::from_raw_fd(descriptors[0]),
            OwnedFd::from_raw_fd(descriptors[1]),
        )
    }
}

fn receive(channel: &OwnedFd) -> (Vec<u8>, Vec<OwnedFd>) {
    let mut bytes = [0u8; 128];
    let mut storage = [0usize; 32];
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = storage.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&storage);
    let count = unsafe { libc::recvmsg(channel.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
    assert!(count > 0);
    assert_eq!(message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC), 0);
    let mut descriptors = Vec::new();
    let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    if !header.is_null() {
        unsafe {
            assert_eq!((*header).cmsg_level, libc::SOL_SOCKET);
            assert_eq!((*header).cmsg_type, libc::SCM_RIGHTS);
            assert_eq!((*header).cmsg_len, libc::CMSG_LEN(16) as usize);
            for index in 0..4 {
                descriptors.push(OwnedFd::from_raw_fd(
                    libc::CMSG_DATA(header).cast::<i32>().add(index).read(),
                ));
            }
        }
    }
    (bytes[..count as usize].to_vec(), descriptors)
}

fn send(channel: &OwnedFd, bytes: &[u8]) -> stdio::Result<()> {
    need(
        unsafe {
            libc::send(
                channel.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        } == bytes.len() as isize,
    )
}

fn start(
    fixture: &Fixture,
) -> (
    OwnedFd,
    mpsc::Receiver<stdio::Result<()>>,
    std::thread::JoinHandle<()>,
) {
    let (sender, receiver) = pair();
    let path = fixture.path("/");
    let (finished, result) = mpsc::channel();
    let child = std::thread::spawn(move || {
        let outcome =
            admit_bound_with(&Root::fixture(&path), &mut held_tests::Quiet, &sender, None);
        finished.send(outcome).unwrap();
    });
    (receiver, result, child)
}

#[test]
fn sender_stays_held_until_receiver_acknowledges_then_confirms_the_same_token() {
    let fixture = held_tests::ready();
    let (receiver, result, child) = start(&fixture);
    let (packet, descriptors) = receive(&receiver);
    assert_eq!(descriptors.len(), 4);
    // Removing the received copies must not release the sender's originals.
    drop(descriptors);
    assert!(matches!(
        result.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    for path in crate::lease::LOCKS {
        let probe = fixture.root().open(path).unwrap();
        assert_eq!(
            unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1
        );
    }
    let token = packet
        .strip_prefix(format!("{}\n", crate::PROTOCOL).as_bytes())
        .unwrap();
    send(
        &receiver,
        &[b"aegis-boot-policy-received-v1\n", token].concat(),
    )
    .unwrap();
    let (confirmation, extra) = receive(&receiver);
    assert!(extra.is_empty());
    assert_eq!(
        confirmation,
        [b"aegis-boot-policy-held-v1\n", token].concat()
    );
    assert!(result.recv_timeout(Duration::from_secs(2)).unwrap().is_ok());
    child.join().unwrap();
    crate::lease::Locks::acquire(&fixture.root()).unwrap();
}

#[test]
fn wrong_receipt_never_confirms_and_all_original_locks_are_released() {
    for reply in [
        b"wrong".to_vec(),
        vec![b'x'; 512],
        [b"aegis-boot-policy-received-v1\n".as_slice(), &[b'0'; 64]].concat(),
    ] {
        let fixture = held_tests::ready();
        let (receiver, result, child) = start(&fixture);
        let (_, descriptors) = receive(&receiver);
        let _ = send(&receiver, &reply);
        assert!(result
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .is_err());
        drop(descriptors);
        child.join().unwrap();
        crate::lease::Locks::acquire(&fixture.root()).unwrap();
    }
}

#[test]
fn closed_receiver_refuses_without_losing_any_original_lock() {
    let fixture = held_tests::ready();
    let (receiver, result, child) = start(&fixture);
    let (_, descriptors) = receive(&receiver);
    drop(receiver);
    assert!(result
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .is_err());
    drop(descriptors);
    child.join().unwrap();
    crate::lease::Locks::acquire(&fixture.root()).unwrap();
}

#[test]
fn changed_guard_during_handoff_refuses_before_final_confirmation() {
    let fixture = held_tests::ready();
    let (receiver, result, child) = start(&fixture);
    let (packet, descriptors) = receive(&receiver);
    let guard = fixture.path(state::GUARD);
    let raw = std::fs::read(&guard).unwrap();
    std::fs::write(guard, [raw.as_slice(), b"extra=changed\n"].concat()).unwrap();
    let token = packet.split(|byte| *byte == b'\n').nth(1).unwrap();
    send(
        &receiver,
        &[b"aegis-boot-policy-received-v1", b"\n".as_slice(), token].concat(),
    )
    .unwrap();
    assert!(result
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .is_err());
    drop(descriptors);
    child.join().unwrap();
    let mut bytes = [0u8; 128];
    assert_eq!(
        unsafe {
            libc::recv(
                receiver.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT,
            )
        },
        0
    );
    crate::lease::Locks::acquire(&fixture.root()).unwrap();
}

#[test]
fn expired_deadline_and_silent_peer_refuse_in_bounded_time() {
    let (_sender, receiver) = pair();
    let token = "0".repeat(64);
    assert!(receipt::acknowledge(&receiver, &token, Duration::ZERO).is_err());
    assert!(receipt::acknowledge(&receiver, &token, Duration::from_secs(91)).is_err());
    let started = std::time::Instant::now();
    assert!(receipt::acknowledge(&receiver, &token, Duration::from_millis(10)).is_err());
    assert!(started.elapsed() >= Duration::from_millis(10));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn ancillary_rights_in_an_ack_are_rejected_without_a_descriptor_leak() {
    let fixture = held_tests::ready();
    let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
    let (receiver, result, child) = start(&fixture);
    let (packet, descriptors) = receive(&receiver);
    let token = packet.split(|byte| *byte == b'\n').nth(1).unwrap();
    let mut reply = [b"aegis-boot-policy-received-v1\n", token].concat();
    let extra = fixture.root().open(state::GUARD).unwrap();
    let mut storage = [0usize; 8];
    let mut vector = libc::iovec {
        iov_base: reply.as_mut_ptr().cast(),
        iov_len: reply.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = storage.as_mut_ptr().cast();
    message.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as usize;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(4) as usize;
        libc::CMSG_DATA(header)
            .cast::<i32>()
            .write(extra.as_raw_fd());
        assert_eq!(
            libc::sendmsg(receiver.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
            reply.len() as isize
        );
    }
    assert!(result
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .is_err());
    child.join().unwrap();
    drop((receiver, descriptors, extra));
    assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), before);
    crate::lease::Locks::acquire(&fixture.root()).unwrap();
}
