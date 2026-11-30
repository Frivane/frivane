use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn prepared() -> Prepared {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("runtime");
    fs::write(&path, crate::runtime::tests::runtime_raw()).unwrap();
    let source = File::open(&path).unwrap();
    let expected = hash(&source).unwrap();
    Prepared::seal(&source, &expected).unwrap()
}

#[test]
fn actual_memfd_refuses_writes_resize_and_new_seals() {
    let prepared = prepared();
    let fd = prepared.0.as_raw_fd();
    assert_eq!(unsafe { libc::pwrite(fd, b"x".as_ptr().cast(), 1, 0) }, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    for size in [0, prepared.0.metadata().unwrap().len() as i64 + 1] {
        assert_eq!(unsafe { libc::ftruncate(fd, size) }, -1);
    }
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_FUTURE_WRITE) },
        -1
    );
}

#[test]
fn descriptor_execution_ignores_later_source_corruption_and_loader_environment() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, crate::runtime::tests::runtime_raw()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let source = File::open(&path).unwrap();
    let prepared = Prepared::seal(&source, &hash(&source).unwrap()).unwrap();
    fs::write(&path, b"replaced source content").unwrap();
    assert!(prepared.probe().is_ok());
}

#[test]
fn unexpected_digest_cannot_be_sealed() {
    let source = File::open(std::env::current_exe().unwrap()).unwrap();
    assert!(Prepared::seal(&source, &"a".repeat(64)).is_err());
}
