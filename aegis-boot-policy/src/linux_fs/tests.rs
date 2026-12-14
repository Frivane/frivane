use std::fs::{self, File};
use std::os::fd::AsRawFd;

#[test]
fn no_replace_preserves_both_files_and_errno() {
    let root = tempfile::tempdir().unwrap();
    let directory = File::open(root.path()).unwrap();
    fs::write(root.path().join("source"), b"source").unwrap();
    fs::write(root.path().join("target"), b"target").unwrap();
    let result = unsafe {
        super::renameat2(
            directory.as_raw_fd(),
            c"source".as_ptr(),
            directory.as_raw_fd(),
            c"target".as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    assert_eq!(result, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EEXIST)
    );
    assert_eq!(fs::read(root.path().join("source")).unwrap(), b"source");
    assert_eq!(fs::read(root.path().join("target")).unwrap(), b"target");
    fs::remove_file(root.path().join("target")).unwrap();
    assert_eq!(
        unsafe {
            super::renameat2(
                directory.as_raw_fd(),
                c"source".as_ptr(),
                directory.as_raw_fd(),
                c"target".as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        },
        0
    );
    assert!(!root.path().join("source").exists());
    assert_eq!(fs::read(root.path().join("target")).unwrap(), b"source");
}

#[test]
fn exchange_keeps_both_entries_and_swaps_contents() {
    let root = tempfile::tempdir().unwrap();
    let directory = File::open(root.path()).unwrap();
    fs::write(root.path().join("source"), b"source").unwrap();
    fs::write(root.path().join("target"), b"target").unwrap();
    let result = unsafe {
        super::renameat2(
            directory.as_raw_fd(),
            c"source".as_ptr(),
            directory.as_raw_fd(),
            c"target".as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    assert_eq!(result, 0);
    assert_eq!(fs::read(root.path().join("source")).unwrap(), b"target");
    assert_eq!(fs::read(root.path().join("target")).unwrap(), b"source");
}
