#![cfg(unix)]
use aegis_client::android_refusal_store::{load, save};
use aegis_client::device_certificate_status::DeviceRefusal;
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn refusal_survives_restart_and_only_blocks_the_rejected_certificate() {
    let root = tempfile::tempdir().unwrap();
    let rejected = "12".repeat(32);
    let replacement = "34".repeat(32);
    assert_eq!(load(root.path(), &rejected).unwrap(), None);
    save(root.path(), &rejected, DeviceRefusal::Revoked).unwrap();
    // Reload solely from disk, with no process-local refusal latch.
    assert_eq!(
        load(root.path(), &rejected).unwrap(),
        Some(DeviceRefusal::Revoked)
    );
    assert_eq!(load(root.path(), &replacement).unwrap(), None);
    assert_eq!(
        load(root.path(), &rejected).unwrap(),
        Some(DeviceRefusal::Revoked)
    );
    save(root.path(), &replacement, DeviceRefusal::Rejected).unwrap();
    assert_eq!(
        load(root.path(), &replacement).unwrap(),
        Some(DeviceRefusal::Rejected)
    );
    assert_eq!(
        load(root.path(), &rejected).unwrap(),
        Some(DeviceRefusal::Revoked)
    );
    let mode = fs::metadata(
        root.path()
            .join(format!("device-refusal-{replacement}.json")),
    )
    .unwrap()
    .permissions()
    .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn unsafe_or_corrupt_saved_refusal_never_admits_a_tunnel() {
    let root = tempfile::tempdir().unwrap();
    let fingerprint = "56".repeat(32);
    save(root.path(), &fingerprint, DeviceRefusal::Rejected).unwrap();
    let path = root
        .path()
        .join(format!("device-refusal-{fingerprint}.json"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(root.path(), &fingerprint).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, b"broken record").unwrap();
    assert!(load(root.path(), &fingerprint).is_err());
    fs::remove_file(&path).unwrap();
    let other = root.path().join("other");
    fs::write(&other, b"{}").unwrap();
    std::os::unix::fs::symlink(&other, &path).unwrap();
    assert!(load(root.path(), &fingerprint).is_err());
}
