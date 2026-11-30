#![cfg(unix)]
use super::*;
use std::{
    fs,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
};

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap()
}

#[test]
fn exact_documents_are_published_once_and_idempotent() {
    let base = fixture();
    let path = publish_to(&base.path().canonicalize().unwrap(), &DOCUMENTS).unwrap();
    let inodes: Vec<_> = DOCUMENTS
        .iter()
        .map(|(name, data)| {
            let file = path.join(name);
            assert_eq!(fs::read(&file).unwrap(), *data);
            let meta = fs::metadata(file).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o644);
            meta.ino()
        })
        .collect();
    assert_eq!(
        publish_to(&base.path().canonicalize().unwrap(), &DOCUMENTS).unwrap(),
        path
    );
    assert_eq!(
        DOCUMENTS
            .iter()
            .map(|(name, _)| fs::metadata(path.join(name)).unwrap().ino())
            .collect::<Vec<_>>(),
        inodes
    );
}

#[test]
fn changed_symlink_and_hardlink_predecessors_are_not_overwritten() {
    let base = fixture();
    let path = publish_to(&base.path().canonicalize().unwrap(), &DOCUMENTS).unwrap();
    let notice = path.join("NOTICE");
    fs::write(&notice, b"foreign sentinel").unwrap();
    assert!(publish_to(base.path(), &DOCUMENTS).is_err());
    assert_eq!(fs::read(&notice).unwrap(), b"foreign sentinel");
    fs::remove_file(&notice).unwrap();
    let victim = base.path().join("victim");
    fs::write(&victim, DOCUMENTS[2].1).unwrap();
    symlink(&victim, &notice).unwrap();
    assert!(publish_to(base.path(), &DOCUMENTS).is_err());
    fs::remove_file(&notice).unwrap();
    fs::hard_link(&victim, &notice).unwrap();
    assert!(publish_to(base.path(), &DOCUMENTS).is_err());
    assert_eq!(fs::read(victim).unwrap(), DOCUMENTS[2].1);
}

#[test]
fn unsafe_directory_and_foreign_members_refuse() {
    let base = fixture();
    let outside = fixture();
    symlink(outside.path(), base.path().join("aegis-server")).unwrap();
    assert!(publish_to(&base.path().canonicalize().unwrap(), &DOCUMENTS).is_err());
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    fs::remove_file(base.path().join("aegis-server")).unwrap();
    let path = publish_to(&base.path().canonicalize().unwrap(), &DOCUMENTS).unwrap();
    fs::write(path.join("foreign"), b"keep").unwrap();
    assert!(publish_to(base.path(), &DOCUMENTS).is_err());
}

#[test]
fn missing_empty_and_traversal_inputs_refuse_before_mutation() {
    let base = fixture();
    assert!(publish_to(base.path(), &DOCUMENTS[..3]).is_err());
    let mut bad = DOCUMENTS;
    bad[0] = ("../LICENSE-MIT", DOCUMENTS[0].1);
    assert!(publish_to(base.path(), &bad).is_err());
    bad = DOCUMENTS;
    bad[0] = ("LICENSE-MIT", b"");
    assert!(publish_to(base.path(), &bad).is_err());
    let oversized = vec![b'x'; 4 * 1024 * 1024 + 1];
    bad = DOCUMENTS;
    bad[2] = ("NOTICE", &oversized);
    assert!(publish_to(base.path(), &bad).is_err());
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);
}

#[test]
fn successor_documents_do_not_remove_old_version() {
    let base = fixture();
    let old = publish_to(&base.path().canonicalize().unwrap(), &DOCUMENTS).unwrap();
    let mut next = DOCUMENTS;
    next[2] = ("NOTICE", b"synthetic successor notice\n");
    let new = publish_to(&base.path().canonicalize().unwrap(), &next).unwrap();
    assert_ne!(new, old);
    assert_eq!(fs::read(old.join("NOTICE")).unwrap(), DOCUMENTS[2].1);
    assert_eq!(fs::read(new.join("NOTICE")).unwrap(), next[2].1);
}
