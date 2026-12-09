use super::*;
use std::{fs, os::unix::fs::PermissionsExt};

#[path = "async_store_tests.rs"]
mod async_store_tests;

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    aegis_core::secret_file::write_private_new(&dir.path().join(".lock"), b"").unwrap();
    dir
}

#[test]
fn missing_sidecar_keeps_legacy_and_invalid_sidecar_never_downgrades() {
    let dir = directory();
    assert!(read(dir.path()).unwrap().is_none());
    aegis_core::secret_file::write_private_new(&dir.path().join(FILE), b"{}").unwrap();
    assert!(read(dir.path()).is_err());
}

#[test]
fn private_publication_refuses_symlinks_hardlinks_and_existing_install() {
    let dir = directory();
    publish(dir.path(), b"initial", false).unwrap();
    assert!(publish(dir.path(), b"replacement", false).is_err());
    assert_eq!(fs::read(dir.path().join(FILE)).unwrap(), b"initial");
    let alias = dir.path().join("alias");
    fs::hard_link(dir.path().join(FILE), &alias).unwrap();
    assert!(publish(dir.path(), b"replacement", true).is_err());
    fs::remove_file(alias).unwrap();
    fs::remove_file(dir.path().join(FILE)).unwrap();
    std::os::unix::fs::symlink(dir.path().join("target"), dir.path().join(FILE)).unwrap();
    assert!(publish(dir.path(), b"replacement", true).is_err());
    assert!(!dir.path().join("target").exists());
}

#[test]
fn publication_is_private_and_atomic_for_a_reader() {
    let dir = directory();
    publish(dir.path(), b"first", false).unwrap();
    let held = fs::File::open(dir.path().join(FILE)).unwrap();
    publish(dir.path(), b"second", true).unwrap();
    use std::io::Read;
    let mut previous = Vec::new();
    held.take(64).read_to_end(&mut previous).unwrap();
    assert_eq!(previous, b"first");
    assert_eq!(fs::read(dir.path().join(FILE)).unwrap(), b"second");
    assert_eq!(
        fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn a_missing_manifest_after_trust_installation_never_becomes_legacy() {
    let dir = directory();
    aegis_core::secret_file::write_private_new(&dir.path().join(BINDING_FILE), b"{}").unwrap();
    assert!(read(dir.path()).is_err());
}
