use super::*;

fn interrupt_source(path: std::path::PathBuf) {
    SOURCE_STEP.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            fs::write(path, vec![b'z'; 4096]).unwrap();
        }));
    });
}

#[test]
fn a_source_changed_during_hash_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, b"original").unwrap();
    let source = File::open(&path).unwrap();
    interrupt_source(path);
    assert!(hash(&source).is_err());
}

#[test]
fn a_source_changed_during_copy_or_seal_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, b"original").unwrap();
    let source = File::open(&path).unwrap();
    let mut target = tempfile::tempfile().unwrap();
    interrupt_source(path.clone());
    assert!(copy(&source, &mut target).is_err());

    fs::write(&path, runtime_raw()).unwrap();
    let expected = hash(&source).unwrap();
    interrupt_source(path);
    assert!(execute::Prepared::seal(&source, &expected).is_err());
}

#[test]
fn source_probe_validates_the_release_fd_without_publishing_owner_state() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    let owner = fixture.owner_raw();
    let expected = hash(&source).unwrap();
    assert!(probe_source_with(source.as_raw_fd(), &expected).is_ok());
    assert_eq!(fixture.owner_raw(), owner);
    assert!(!fixture.path(VAULT).exists());
    assert!(probe_source_with(source.as_raw_fd(), &"0".repeat(64)).is_err());
}

#[test]
fn source_probe_refuses_an_old_runtime_before_any_owner_write() {
    let fixture = Fixture::new();
    let mut raw = runtime_raw();
    let protocol = crate::RUNTIME_PROTOCOL.as_bytes();
    let at = raw
        .windows(protocol.len())
        .position(|part| part == protocol)
        .unwrap();
    raw[at..at + protocol.len()].copy_from_slice(b"aegis-boot-policy-runtime-v0");
    let source = fixture.source(&raw);
    assert!(probe_source_with(source.as_raw_fd(), &digest(&raw)).is_err());
    assert!(!fixture.path(VAULT).exists());
}
