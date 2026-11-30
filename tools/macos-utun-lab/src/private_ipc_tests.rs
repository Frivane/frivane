use super::*;
use crate::admission_test_support::Fixture;
use std::os::unix::fs::symlink;

#[test]
fn f73_private_ipc_is_unique_bounded_and_cleans_only_its_own_names() {
    let root = Fixture::new();
    let owner = unsafe { libc::geteuid() };
    let report = root.0.join("admission.json");
    let first = SessionListener::bind(&report, owner).unwrap();
    let socket = read_report(&report, owner, std::process::id() as i32).unwrap();
    assert_eq!(socket, first.socket);
    assert_eq!(
        fs::symlink_metadata(&first.directory).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::metadata(&report).unwrap().mode() & 0o777, 0o600);
    assert!(SessionListener::bind(&report, owner).is_err());
    fs::write(root.0.join("keep"), b"untouched").unwrap();
    drop(first);
    assert!(!report.exists());
    assert!(!socket.exists());
    let second = SessionListener::bind(&report, owner).unwrap();
    assert_ne!(socket, second.socket);
    assert_eq!(fs::read(root.0.join("keep")).unwrap(), b"untouched");
}

#[test]
fn f73_report_uid_pid_alias_and_writable_private_parent_refuse() {
    let root = Fixture::new();
    let owner = unsafe { libc::geteuid() };
    let report = root.0.join("admission.json");
    let session = SessionListener::bind(&report, owner).unwrap();
    assert!(read_report(&report, owner, std::process::id() as i32 + 1).is_err());
    assert!(read_report(&report, owner + 1, std::process::id() as i32).is_err());
    let saved = root.0.join("saved");
    fs::rename(&report, &saved).unwrap();
    symlink(&saved, &report).unwrap();
    assert!(read_report(&report, owner, std::process::id() as i32).is_err());
    fs::remove_file(&report).unwrap();
    fs::rename(&saved, &report).unwrap();
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(read_report(&report, owner, std::process::id() as i32).is_err());
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
    drop(session);
}

#[test]
fn f73_private_ipc_socketpair_connect_control_uses_report_not_guessed_socket() {
    let root = Fixture::new();
    let owner = unsafe { libc::geteuid() };
    let report = root.0.join("admission.json");
    let session = SessionListener::bind(&report, owner).unwrap();
    let client = connect(&report, owner, std::process::id() as i32).unwrap();
    let (server, _) = session.listener.accept().unwrap();
    drop(client);
    drop(server);
    assert!(read_report(&session.socket, owner, std::process::id() as i32).is_err());
}
