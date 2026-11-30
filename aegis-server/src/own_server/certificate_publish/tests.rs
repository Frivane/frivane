use super::*;
use std::{
    fs,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
};

#[test]
fn ownserver_rotation_publication_is_cas_and_retains_owner_group_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.pem");
    fs::write(&path, b"old public").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let old = fs::metadata(&path).unwrap();
    assert!(publish(&path, b"foreign", b"new public").is_err());
    assert_eq!(fs::read(&path).unwrap(), b"old public");
    publish(&path, b"old public", b"new public").unwrap();
    let next = fs::metadata(&path).unwrap();
    assert_eq!(
        (old.uid(), old.gid(), old.mode()),
        (next.uid(), next.gid(), next.mode())
    );
    assert_eq!(fs::read(&path).unwrap(), b"new public");
    assert!(publish(&path, b"old public", b"other public").is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn ownserver_rotation_publication_refuses_links_and_publicly_writable_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.pem");
    let alias = dir.path().join("alias.pem");
    fs::write(&path, b"old").unwrap();
    symlink(&path, &alias).unwrap();
    assert!(publish(&alias, b"old", b"next").is_err());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&path, &alias).unwrap();
    assert!(publish(&path, b"old", b"next").is_err());
    fs::remove_file(&alias).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(publish(&path, b"old", b"next").is_err());
    assert_eq!(fs::read(&path).unwrap(), b"old");
}
