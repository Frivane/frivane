use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn private_key_lifecycle_exports_only_public_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ech.json");
    let initial = issue(&path, "cover.test").unwrap();
    assert_eq!(public_config(&path).unwrap(), initial);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(issue(&path, "cover.test").is_err());
    let (_, before, _) = keyring::load(&path, "cover.test").unwrap();
    let rotated = rotate(&path, 3600).unwrap();
    assert_ne!(initial, rotated);
    assert_eq!(public_config(&path).unwrap(), rotated);
    let (_, after, _) = keyring::load(&path, "cover.test").unwrap();
    assert_ne!(before, after);
    assert!(rotate(&path, 3600).is_err());
    assert!(keyring::load(&path, "other.test").is_err());
    assert!(rotate(&path, 0).is_err());
    assert!(rotate(&path, 604801).is_err());
}

#[test]
fn insecure_or_symlink_key_files_are_rejected_without_echoing_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ech.json");
    issue(&path, "cover.test").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(public_config(&path).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(public_config(&link).is_err());
    std::fs::write(&path, b"synthetic-private-marker").unwrap();
    let error = public_config(&path).unwrap_err().to_string();
    assert!(!error.contains("synthetic-private-marker"));
}

#[test]
fn expired_predecessor_is_removed_from_the_loaded_keyset() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ech.json");
    issue(&path, "cover.test").unwrap();
    rotate(&path, 3600).unwrap();
    let (_, overlapping, _) = keyring::load(&path, "cover.test").unwrap();
    let mut ring: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    ring["previous"]["not_after"] = 1.into();
    std::fs::write(&path, serde_json::to_vec(&ring).unwrap()).unwrap();
    let (_, expired, _) = keyring::load(&path, "cover.test").unwrap();
    assert_ne!(expired, overlapping);
    rotate(&path, 3600).unwrap();
}

#[test]
fn invalid_names_are_refused_before_writing_keys() {
    let dir = tempfile::tempdir().unwrap();
    for value in [
        "127.0.0.1",
        "cover.123",
        "cover.0123",
        "cover.0x",
        "cover.0x123",
        "localhost",
        "UPPER.test",
        "a..test",
        "-a.test",
        "a.test.",
        "a\0.test",
    ] {
        let path = dir.path().join("ech.json");
        assert!(issue(&path, value).is_err());
        assert!(!path.exists());
    }
}

#[test]
fn issue_preserves_existing_destination_and_rejects_dangling_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ech.json");
    let initial = issue(&path, "cover.test").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(issue(&path, "other.test").is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(public_config(&path).unwrap(), initial);
    let link = dir.path().join("dangling.json");
    let target = dir.path().join("absent.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(issue(&link, "cover.test").is_err());
    assert!(std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!target.exists());
}
