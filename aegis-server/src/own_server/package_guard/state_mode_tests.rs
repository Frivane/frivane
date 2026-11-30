use super::{
    tests::{manifest, state},
    *,
};

fn installer_state(guard: &Guard, format: &str) {
    let mut value = state();
    value["registry_format"] = format.into();
    let path = guard.root.join("state.json");
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

fn commit_update(guard: &Guard, build: u64, digest: &str) {
    installer_state(guard, GUARDED_FORMAT);
    guard.commit(&manifest(build), digest).unwrap();
    let state: Value = guard.read("state.json").unwrap().unwrap();
    assert_eq!(state["build_number"], build);
    assert_eq!(state["registry_format"], GUARDED_FORMAT);
    assert!(!guard.floor().unwrap().unwrap().pending);
    assert_eq!(
        fs::metadata(guard.root.join("state.json")).unwrap().mode() & 0o777,
        0o644
    );
}

#[test]
fn ownserver_os09_existing_public_state_publishes_epoch_floor_and_allows_next_update() {
    let dir = tempfile::tempdir().unwrap();
    let guard = Guard::open(&dir.path().join("server"), &dir.path().join("policy")).unwrap();
    installer_state(&guard, "aegis-device-registry-v2");
    let digest = "11".repeat(32);
    guard.prepare(&manifest(10), &digest, true).unwrap();
    let published: Value = read_at(&guard.root, "state.json").unwrap().unwrap();
    assert_eq!(published["registry_format"], GUARDED_FORMAT);
    assert!(guard.floor().unwrap().unwrap().pending);
    assert_eq!(guard.floor().unwrap().unwrap().build_number, 10);
    commit_update(&guard, 10, &digest);
    let next = "22".repeat(32);
    guard.prepare(&manifest(11), &next, false).unwrap();
    commit_update(&guard, 11, &next);
    assert!(guard.prepare(&manifest(10), &digest, false).is_err());
    assert!(guard
        .prepare(&manifest(11), &"33".repeat(32), false)
        .is_err());
    // Retry the exact successful package: prepare/commit remains idempotent.
    guard.prepare(&manifest(11), &next, false).unwrap();
    guard.commit(&manifest(11), &next).unwrap();
    assert!(!guard.floor().unwrap().unwrap().pending);
}

#[test]
fn ownserver_os09_fresh_public_state_commits_pending_and_allows_another_update() {
    let dir = tempfile::tempdir().unwrap();
    let guard = Guard::open(&dir.path().join("server"), &dir.path().join("policy")).unwrap();
    let digest = "11".repeat(32);
    guard.prepare(&manifest(10), &digest, false).unwrap();
    assert!(guard.floor().unwrap().unwrap().pending);
    commit_update(&guard, 10, &digest);
    guard
        .prepare(&manifest(11), &"22".repeat(32), false)
        .unwrap();
    commit_update(&guard, 11, &"22".repeat(32));
}

#[test]
fn ownserver_os09_public_state_reader_does_not_relax_private_records_or_custody() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let guard = Guard::open(&dir.path().join("server"), &dir.path().join("policy")).unwrap();
    installer_state(&guard, "aegis-device-registry-v2");
    assert!(guard.read::<Value>("state.json").unwrap().is_some());
    let path = guard.root.join("state.json");
    let alias = guard.root.join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert!(guard.read::<Value>("state.json").is_err());
    fs::remove_file(&path).unwrap();
    symlink(&alias, &path).unwrap();
    assert!(guard.read::<Value>("state.json").is_err());
    fs::remove_file(&path).unwrap();
    installer_state(&guard, "aegis-device-registry-v2");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(guard.read::<Value>("state.json").is_err());
    for name in ["journal.json", "package-floor.json"] {
        let path = guard.directory(name).join(name);
        fs::write(&path, b"{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(guard.read::<Value>(name).is_err());
    }
}
