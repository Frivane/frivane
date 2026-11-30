//! Real descriptor transfer over a kernel UNIX socket pair: exactly one
//! close-on-exec descriptor becomes a capture handle; extra or missing
//! descriptors, refusals and helper death never do.
#![cfg(unix)]

use aegis_capture_privsep::fdpass::{receive, send, send_many, Received};
use aegis_capture_privsep::handoff::{finish_grant, finish_origin};
use aegis_capture_privsep::peer::peer_credentials;
use aegis_capture_privsep::policy::{admit_helper_peer, PolicyError};
use aegis_capture_privsep::wire::{Grant, IfName, Refusal, Reply, MAX_REPLY_LEN};
use std::cell::Cell;
use std::fs::File;
use std::net::{Ipv6Addr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};

fn name() -> IfName {
    IfName::new("aegis-tun0").unwrap()
}

fn grant() -> Grant {
    Grant {
        generation: 11,
        ifname: name(),
        ifindex: 7,
        pinned: vec!["2001:db8::1".parse().unwrap()],
    }
}

fn transfer(payload: &[u8], descriptors: usize) -> Received {
    let (left, right) = UnixDatagram::pair().unwrap();
    let files: Vec<File> = (0..descriptors)
        .map(|_| File::open("/dev/null").unwrap())
        .collect();
    let borrowed: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
    send_many(left.as_fd(), payload, &borrowed).unwrap();
    receive(right.as_fd(), MAX_REPLY_LEN).unwrap()
}

#[test]
fn exactly_one_descriptor_crosses_and_is_close_on_exec() {
    let (left, right) = UnixDatagram::pair().unwrap();
    let file = File::open("/dev/null").unwrap();
    send(left.as_fd(), b"hello", Some(file.as_fd())).unwrap();
    let received = receive(right.as_fd(), 64).unwrap();
    assert_eq!(received.payload, b"hello");
    assert_eq!(received.descriptors.len(), 1);
    assert!(!received.truncated);
    let flags = unsafe { libc::fcntl(received.descriptors[0].as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    let (granted, admitted) = finish_grant(
        transfer(&grant().encode().unwrap(), 1),
        11,
        &name(),
        &["2001:db8::1".parse::<Ipv6Addr>().unwrap()],
        || true,
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(admitted, grant());
    assert!(granted.as_raw_fd() >= 0);
}

#[test]
fn extra_or_missing_descriptor_is_refused_by_grant_completion() {
    let bytes = grant().encode().unwrap();
    let extra = transfer(&bytes, 2);
    assert_eq!(extra.descriptors.len(), 2);
    assert_eq!(
        finish_grant(extra, 11, &name(), &[], || true, |_, _| Ok(())).unwrap_err(),
        PolicyError::DescriptorCount
    );
    assert_eq!(
        finish_grant(
            transfer(&bytes, 0),
            11,
            &name(),
            &[],
            || true,
            |_, _| Ok(())
        )
        .unwrap_err(),
        PolicyError::DescriptorCount
    );
}

#[test]
fn truncated_payload_is_reported_and_refused() {
    let (left, right) = UnixDatagram::pair().unwrap();
    send(left.as_fd(), &[7u8; 100], None).unwrap();
    let received = receive(right.as_fd(), 10).unwrap();
    assert!(received.truncated);
    assert_eq!(
        finish_grant(received, 11, &name(), &[], || true, |_, _| Ok(())).unwrap_err(),
        PolicyError::Malformed
    );
}

#[test]
fn stale_generation_is_refused_after_transfer() {
    assert_eq!(
        finish_grant(
            transfer(&grant().encode().unwrap(), 1),
            12,
            &name(),
            &[],
            || true,
            |_, _| Ok(())
        )
        .unwrap_err(),
        PolicyError::StaleGeneration
    );
}

#[test]
fn helper_exit_before_or_during_verification_refuses_the_grant() {
    assert_eq!(
        finish_grant(
            transfer(&grant().encode().unwrap(), 1),
            11,
            &name(),
            &[],
            || false,
            |_, _| Ok(())
        )
        .unwrap_err(),
        PolicyError::HelperExited
    );
    let calls = Cell::new(0);
    assert_eq!(
        finish_grant(
            transfer(&grant().encode().unwrap(), 1),
            11,
            &name(),
            &[],
            || {
                calls.set(calls.get() + 1);
                calls.get() == 1
            },
            |_, _| Ok(())
        )
        .unwrap_err(),
        PolicyError::HelperExited
    );
}

#[test]
fn verification_failure_and_refusals_are_surfaced() {
    assert_eq!(
        finish_grant(
            transfer(&grant().encode().unwrap(), 1),
            11,
            &name(),
            &[],
            || true,
            |_, _| Err(PolicyError::TunIdentity)
        )
        .unwrap_err(),
        PolicyError::TunIdentity
    );
    assert_eq!(
        finish_grant(
            transfer(&Refusal::Busy.encode(), 0),
            11,
            &name(),
            &[],
            || true,
            |_, _| Ok(())
        )
        .unwrap_err(),
        PolicyError::Refused(Refusal::Busy)
    );
    // A refusal carrying a descriptor is malformed, not a refusal.
    assert_eq!(
        finish_grant(
            transfer(&Refusal::Busy.encode(), 1),
            11,
            &name(),
            &[],
            || true,
            |_, _| Ok(())
        )
        .unwrap_err(),
        PolicyError::DescriptorCount
    );
}

#[test]
fn origin_answers_carry_no_descriptor_and_need_a_live_helper() {
    let found: SocketAddrV4 = "198.51.100.9:443".parse().unwrap();
    let answer = Reply::encode_origin(Some(found));
    assert_eq!(
        finish_origin(transfer(&answer, 0), || true),
        Ok(Some(found))
    );
    assert_eq!(
        finish_origin(transfer(&Reply::encode_origin(None), 0), || true),
        Ok(None)
    );
    assert_eq!(
        finish_origin(transfer(&answer, 1), || true),
        Err(PolicyError::DescriptorCount)
    );
    assert_eq!(
        finish_origin(transfer(&answer, 0), || false),
        Err(PolicyError::HelperExited)
    );
    assert_eq!(
        finish_origin(transfer(&grant().encode().unwrap(), 0), || true),
        Err(PolicyError::Malformed)
    );
    assert_eq!(
        finish_origin(transfer(&Refusal::Stale.encode(), 0), || true),
        Err(PolicyError::Refused(Refusal::Stale))
    );
}

#[test]
fn kernel_peer_credentials_name_this_process_and_gate_root() {
    let (left, _right) = UnixStream::pair().unwrap();
    let credentials = peer_credentials(left.as_fd()).unwrap();
    assert_eq!(credentials.uid, unsafe { libc::geteuid() });
    assert_eq!(credentials.pid, std::process::id() as i32);
    assert_eq!(
        admit_helper_peer(&credentials).is_ok(),
        unsafe { libc::geteuid() } == 0
    );
}
