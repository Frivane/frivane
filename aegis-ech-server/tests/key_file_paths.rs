#![cfg(unix)]
//! Key publication must not use a destination as an administrative file.
use aegis_ech_server::{issue, public_config, rotate};

#[test]
fn issue_lock_path_alias_must_not_publish_empty_final_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.ech-lock");
    assert!(!path.exists());
    let result = issue(&path, "cover.test");
    match result {
        Ok(pin) => assert_eq!(public_config(&path).unwrap(), pin),
        Err(_) => assert!(
            !path.exists(),
            "failed issue created its final file through the sidecar lock"
        ),
    }
}

#[test]
fn reserved_names_are_rejected_before_accessing_the_parent() {
    let dir = tempfile::tempdir().unwrap();
    let missing_parent = dir.path().join("absent");
    for filename in [
        "keys.ech-lock",
        "keys.ECH-LOCK",
        ".ech-lock",
        ".ech-tmp-fixed",
        ".ECH-TMP-fixed.json",
    ] {
        let path = missing_parent.join(filename);
        for error in [
            issue(&path, "cover.test").unwrap_err(),
            rotate(&path, 3600).unwrap_err(),
        ] {
            assert!(error.to_string().contains("reserved ECH output name"));
        }
        assert!(!missing_parent.exists());
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn issue_symlink_to_absent_lock_leaves_both_paths_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let lock = path.with_extension("ech-lock");
    std::os::unix::fs::symlink(&lock, &path).unwrap();
    assert!(issue(&path, "cover.test").is_err());
    assert_eq!(std::fs::read_link(&path).unwrap(), lock);
    assert!(!lock.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn issue_symlink_to_existing_lock_preserves_its_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let lock = path.with_extension("ech-lock");
    let initial = issue(&path, "cover.test").unwrap();
    assert_eq!(public_config(&path).unwrap(), initial);
    let lock_bytes = std::fs::read(&lock).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&lock, &path).unwrap();
    assert!(issue(&path, "cover.test").is_err());
    assert_eq!(std::fs::read_link(&path).unwrap(), lock);
    assert_eq!(std::fs::read(&lock).unwrap(), lock_bytes);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn issue_directory_destination_does_not_create_administrative_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    std::fs::create_dir(&path).unwrap();
    assert!(issue(&path, "cover.test").is_err());
    assert!(path.is_dir());
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn issue_refuses_symlink_lock_without_creating_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let lock = path.with_extension("ech-lock");
    std::os::unix::fs::symlink(&path, &lock).unwrap();
    assert!(issue(&path, "cover.test").is_err());
    assert!(!path.exists());
    assert_eq!(std::fs::read_link(&lock).unwrap(), path);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn issue_refuses_trailing_directory_components_without_creating_files() {
    let dir = tempfile::tempdir().unwrap();
    for filename in ["keys.json/", "keys.json/."] {
        assert!(issue(&dir.path().join(filename), "cover.test").is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[test]
fn non_ascii_leaf_names_are_rejected_before_accessing_the_parent() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let missing_parent = dir.path().join("absent");
    for filename in [
        std::ffi::OsStr::new("keys.ech-locK"),
        std::ffi::OsStr::new(".ech-\u{200c}tmp-fixed"),
        std::ffi::OsStr::from_bytes(b"keys.\xff"),
    ] {
        let path = missing_parent.join(filename);
        for error in [
            issue(&path, "cover.test").unwrap_err(),
            rotate(&path, 3600).unwrap_err(),
        ] {
            assert!(error.to_string().contains("file name must use ASCII"));
        }
        assert!(!missing_parent.exists());
    }
}

#[test]
fn ascii_key_leaf_in_unicode_parent_can_be_issued_and_rotated() {
    let dir = tempfile::Builder::new().prefix("ключи-").tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let initial = issue(&path, "cover.test").unwrap();
    assert_eq!(public_config(&path).unwrap(), initial);
    let rotated = rotate(&path, 3600).unwrap();
    assert_ne!(initial, rotated);
    assert_eq!(public_config(&path).unwrap(), rotated);
}
