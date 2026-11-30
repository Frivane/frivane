use super::*;
use std::os::unix::fs::PermissionsExt;

fn private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn f32_held_read_refuses_hardlink_even_with_current_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let path = root.join("source");
    private(&path, b"owned source");
    let owner = unsafe { libc::geteuid() };
    assert_eq!(read_as(&path, 100, owner, &root).unwrap(), b"owned source");
    fs::hard_link(&path, root.join("alias")).unwrap();
    assert!(read_as(&path, 100, owner, &root).is_err());
    fs::remove_file(root.join("alias")).unwrap();
    assert!(read_as(&path, 100, owner, &root).is_ok());
}

#[test]
fn f32_identity_scan_enforces_roster_member_mode_links_and_size() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let path = root.join("identity");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    for name in [
        "identity.json",
        "device.key",
        "device.pem",
        "bundle-profile.sha256",
    ] {
        private(&path.join(name), b"fixture");
    }
    let owner = unsafe { libc::geteuid() };
    assert!(scan_directory(&path, owner, &root).is_ok());
    private(&path.join("foreign"), b"no adoption");
    assert!(scan_directory(&path, owner, &root).is_err());
    fs::remove_file(path.join("foreign")).unwrap();
    let key = path.join("device.key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(scan_directory(&path, owner, &root).is_err());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&key, root.join("other-key")).unwrap();
    assert!(scan_directory(&path, owner, &root).is_err());
    fs::remove_file(root.join("other-key")).unwrap();
    fs::File::options()
        .write(true)
        .open(&key)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    assert!(scan_directory(&path, owner, &root).is_err());
    private(&key, b"restored");
    assert!(scan_directory(&path, owner, &root).is_ok());
    fs::remove_file(path.join("device.pem")).unwrap();
    assert!(scan_directory(&path, owner, &root).is_err());
}
