use super::*;
use std::{io::Write, os::unix::fs::PermissionsExt};

fn pair(kind: i32) -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                kind | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        },
        0
    );
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn config(fd: i32) -> Config {
    let mut value = super::super::test_support::config(&"ab".repeat(32), &"cd".repeat(32));
    value.channel_fd = fd;
    value
}

fn sealed(bytes: &[u8], seal: bool) -> File {
    let fd = unsafe {
        libc::memfd_create(
            c"aegis-qualification-test".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    assert!(fd >= 0);
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    file.write_all(bytes).unwrap();
    file.set_permissions(std::fs::Permissions::from_mode(0o400))
        .unwrap();
    if seal {
        let required =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, required) }, 0);
    }
    file
}

#[test]
fn qualification_attestation_transport_is_local_bounded_and_nonblocking() {
    let (sender, receiver) = pair(libc::SOCK_SEQPACKET);
    let channel = Channel::new(&config(sender.as_raw_fd())).unwrap();
    channel.send(b"public qualification fixture").unwrap();
    let mut bytes = [0u8; MAX_FRAME];
    let count = unsafe {
        libc::recv(
            receiver.as_raw_fd(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT,
        )
    };
    assert!(count > 0);
    assert_eq!(&bytes[..count as usize], b"public qualification fixture");
    assert!(channel.send(&[]).is_err());
    assert!(channel.send(&[0u8; MAX_FRAME + 1]).is_err());
    drop(receiver);
    assert!(
        channel.send(b"receiver departed").is_err(),
        "must not SIGPIPE or wait for the observer"
    );
}

#[test]
fn qualification_attestation_transport_rejects_wrong_peer_and_socket_type() {
    let (sender, _receiver) = pair(libc::SOCK_SEQPACKET);
    let mut wrong = config(sender.as_raw_fd());
    wrong.peer_pid += 1;
    assert!(Channel::new(&wrong).is_err());
    let (stream, _receiver) = pair(libc::SOCK_STREAM);
    assert!(Channel::new(&config(stream.as_raw_fd())).is_err());
}

#[test]
fn qualification_attestation_config_requires_sealed_memfd_before_reading() {
    let bytes = serde_json::to_vec(&config(3)).unwrap();
    let valid = sealed(&bytes, true);
    assert!(Config::from_sealed_fd(valid.as_raw_fd()).is_ok());
    let unsealed = sealed(&bytes, false);
    assert!(Config::from_sealed_fd(unsealed.as_raw_fd())
        .err()
        .unwrap()
        .to_string()
        .contains("sealed context"));
    let mut regular = tempfile::tempfile().unwrap();
    regular
        .write_all(b"private fixture must not be parsed")
        .unwrap();
    assert!(Config::from_sealed_fd(regular.as_raw_fd())
        .err()
        .unwrap()
        .to_string()
        .contains("sealed context"));
}

#[test]
fn qualification_attestation_config_expiry_and_unknown_fields_refuse() {
    let value = config(3);
    assert!(value.validate(value.not_before_unix_secs).is_ok());
    assert!(value.validate(value.not_after_unix_secs).is_err());
    assert!(value.validate(value.not_before_unix_secs - 1).is_err());
    let mut json = serde_json::to_value(value).unwrap();
    json["unknown"] = true.into();
    let file = sealed(&serde_json::to_vec(&json).unwrap(), true);
    assert!(Config::from_sealed_fd(file.as_raw_fd()).is_err());
}
