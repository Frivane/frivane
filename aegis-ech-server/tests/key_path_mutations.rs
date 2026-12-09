#![cfg(unix)]
//! Both writers must reject hostile entries before creating administrative files.
use aegis_ech_server::{issue, rotate};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn refuse_both(path: &Path) {
    assert!(issue(path, "cover.test").is_err());
    assert!(rotate(path, 3600).is_err());
}

#[test]
fn dangling_destination_to_own_lock_does_not_create_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let lock = path.with_extension("ech-lock");
    symlink(&lock, &path).unwrap();
    refuse_both(&path);
    assert_eq!(std::fs::read_link(&path).unwrap(), lock);
    assert!(!lock.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn directory_destination_does_not_create_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    std::fs::create_dir(&path).unwrap();
    refuse_both(&path);
    assert!(path.is_dir());
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn destination_symlink_to_existing_lock_preserves_every_entry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let lock = path.with_extension("ech-lock");
    issue(&path, "cover.test").unwrap();
    let bytes = std::fs::read(&lock).unwrap();
    std::fs::remove_file(&path).unwrap();
    symlink(&lock, &path).unwrap();
    refuse_both(&path);
    assert_eq!(std::fs::read_link(&path).unwrap(), lock);
    assert_eq!(std::fs::read(&lock).unwrap(), bytes);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn insecure_final_file_is_rejected_before_lock_creation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    std::fs::write(&path, b"synthetic unrelated file").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    refuse_both(&path);
    assert_eq!(std::fs::read(&path).unwrap(), b"synthetic unrelated file");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn invalid_lock_entries_preserve_valid_key_and_directory() {
    for kind in ["directory", "symlink", "permissions", "hardlink"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let lock = path.with_extension("ech-lock");
        issue(&path, "cover.test").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&lock).unwrap();
        match kind {
            "directory" => std::fs::create_dir(&lock).unwrap(),
            "symlink" => symlink(dir.path().join("absent"), &lock).unwrap(),
            "permissions" => {
                std::fs::write(&lock, b"synthetic unrelated file").unwrap();
                std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            "hardlink" => std::fs::hard_link(&path, &lock).unwrap(),
            _ => unreachable!(),
        }
        refuse_both(&path);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}

#[test]
fn missing_rotation_destination_leaves_no_files() {
    let dir = tempfile::tempdir().unwrap();
    assert!(rotate(&dir.path().join("keys.json"), 3600).is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn embedded_nul_and_parent_like_stems_leave_no_files() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    for leaf in [OsStr::new("..json"), OsStr::from_bytes(b"keys.ech-lock\0")] {
        refuse_both(&dir.path().join(leaf));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[test]
fn malformed_private_destination_leaves_no_new_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    aegis_core::secret_file::write_private_new(&path, b"synthetic unrelated file").unwrap();
    refuse_both(&path);
    assert_eq!(std::fs::read(&path).unwrap(), b"synthetic unrelated file");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn unrelated_private_lock_is_rejected_without_new_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let lock = path.with_extension("ech-lock");
    aegis_core::secret_file::write_private_new(&lock, b"synthetic unrelated file").unwrap();
    refuse_both(&path);
    assert_eq!(std::fs::read(&lock).unwrap(), b"synthetic unrelated file");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn empty_legacy_lock_remains_compatible() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let lock = path.with_extension("ech-lock");
    aegis_core::secret_file::write_private_new(&lock, b"").unwrap();
    issue(&path, "cover.test").unwrap();
    rotate(&path, 3600).unwrap();
    assert_eq!(std::fs::read(&lock).unwrap(), b"");
}

#[test]
fn busy_writer_preserves_all_entries() {
    use std::os::fd::AsRawFd;
    for rotation in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let lock = path.with_extension("ech-lock");
        issue(&path, "cover.test").unwrap();
        if !rotation {
            std::fs::remove_file(&path).unwrap();
        }
        let bytes = std::fs::read(&path).ok();
        let file = std::fs::File::open(&lock).unwrap();
        // SAFETY: this live descriptor owns the test's advisory lock.
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let result = if rotation {
            rotate(&path, 3600)
        } else {
            issue(&path, "cover.test")
        };
        assert!(result.unwrap_err().to_string().contains("writer is busy"));
        assert_eq!(std::fs::read(&path).ok(), bytes);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1 + usize::from(rotation)
        );
    }
}
