use super::*;
use crate::admission_test_support::Fixture;

fn parent_for_socket(root: &Path, length: usize) -> PathBuf {
    // Proposed /u<32hex>/s suffix: 128 random bits, 36 UTF-8 bytes total.
    let parent_len = length - 36;
    let padding = parent_len
        .checked_sub(root.as_os_str().as_encoded_bytes().len() + 1)
        .unwrap();
    let parent = root.join("p".repeat(padding));
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    parent
}

#[test]
fn f73_socket_103_bytes_binds_and_report_still_connects() {
    let root = Fixture::new();
    let parent = parent_for_socket(&root.0, 103);
    let owner = unsafe { libc::geteuid() };
    let report = parent.join("admission.json");
    let session = SessionListener::bind(&report, owner).unwrap();
    assert_eq!(session.socket.as_os_str().as_encoded_bytes().len(), 103);
    let client = connect(&report, owner, std::process::id() as i32).unwrap();
    let (server, _) = session.listener.accept().unwrap();
    drop(client);
    drop(server);
}

#[test]
fn f73_socket_104_bytes_refuses_before_directory_or_report_creation() {
    let root = Fixture::new();
    let parent = parent_for_socket(&root.0, 104);
    let report = parent.join("admission.json");
    let error = match SessionListener::bind(&report, unsafe { libc::geteuid() }) {
        Ok(_) => panic!("104-byte socket path must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("103-byte"));
    assert_eq!(fs::read_dir(parent).unwrap().count(), 0);
    assert!(!report.exists());
}
