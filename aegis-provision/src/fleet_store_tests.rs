use super::*;

#[test]
fn interrupted_writer_lock_prevents_another_owner_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let first = acquire(dir.path()).unwrap();
    assert!(acquire(dir.path()).is_err());
    drop(first);
    assert!(acquire(dir.path()).is_ok());
}

#[test]
fn atomic_publication_preserves_previous_readers_and_never_follows_a_link() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path(), b"previous", false).unwrap();
    assert!(publish(dir.path(), b"overwrite", false).is_err());
    let previous = fs::File::open(dir.path().join(LIST)).unwrap();
    publish(dir.path(), b"next", true).unwrap();
    let mut bytes = Vec::new();
    previous.take(64).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"previous");
    assert_eq!(
        &**secret_file::read(&dir.path().join(LIST), 64).unwrap(),
        b"next"
    );
    fs::remove_file(dir.path().join(LIST)).unwrap();
    std::os::unix::fs::symlink(dir.path().join("absent"), dir.path().join(LIST)).unwrap();
    assert!(publish(dir.path(), b"rejected", true).is_err());
    assert!(!dir.path().join("absent").exists());
}

#[test]
fn envelope_export_uses_existing_public_key_and_never_contains_private_material() {
    let dir = tempfile::tempdir().unwrap();
    let body = crate::fleet::tests::manifest();
    initialize(dir.path(), body, 100).unwrap();
    let list = fs::read(dir.path().join(LIST)).unwrap();
    // Export needs no private key and cannot generate a replacement key.
    fs::remove_file(dir.path().join(KEY)).unwrap();
    let text = envelope(dir.path(), 101).unwrap();
    assert!(text.starts_with("-----BEGIN DATA PACKAGE-----\n"));
    assert!(!text.contains("PRIVATE KEY"));
    assert_eq!(fs::read(dir.path().join(LIST)).unwrap(), list);
    assert!(!dir.path().join(KEY).exists());
    assert!(envelope(dir.path(), 200).is_err());
    secret_file::write_private_new(&dir.path().join("blocked"), b"preserve").unwrap();
    assert!(!dir.path().join(".own-fleet.lock").exists());
}
