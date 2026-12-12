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

#[test]
fn a_refusal_saved_by_an_older_client_is_asked_again() {
    let root = tempfile::tempdir().unwrap();
    let fingerprint = "78".repeat(32);
    save(root.path(), &fingerprint, DeviceRefusal::Revoked).unwrap();
    let path = root
        .path()
        .join(format!("device-refusal-{fingerprint}.json"));
    let older = |code: &str| {
        format!(r#"{{"version":1,"certificate_sha256":"{fingerprint}","code":"{code}"}}"#)
    };
    for code in ["certificate_revoked", "device_authorization_rejected"] {
        fs::write(&path, older(code)).unwrap();
        assert_eq!(load(root.path(), &fingerprint).unwrap(), None, "{code}");
    }
    // A damaged old record still admits nothing.
    fs::write(&path, older("unknown")).unwrap();
    assert!(load(root.path(), &fingerprint).is_err());
    // What the verified server names now is kept.
    save(root.path(), &fingerprint, DeviceRefusal::Revoked).unwrap();
    assert_eq!(
        load(root.path(), &fingerprint).unwrap(),
        Some(DeviceRefusal::Revoked)
    );
}
