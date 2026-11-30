use super::*;

pub(super) fn manifest(build: u64) -> ReleaseManifest {
    ReleaseManifest {
        arch: "x86_64".into(),
        installer_sha256: "ab".repeat(32),
        schema: aegis_own_server_policy::manifest::SCHEMA.into(),
        server_sha256: "cd".repeat(32),
        version: format!("display-{build}"),
        registry_format: GUARDED_FORMAT.into(),
        build_number: build,
        signing_key_id: "ef".repeat(32),
    }
}
pub(super) fn state() -> Value {
    json!({"schema":"aegis-own-v1","binary_sha256":"cd".repeat(32),
    "registry_format":"aegis-device-registry-v2","profile_sha256":"ab".repeat(32)})
}

#[test]
fn ownserver_os09_missing_floor_for_known_build_is_not_legacy_adoption() {
    let dir = tempfile::tempdir().unwrap();
    let guard = Guard::open(&dir.path().join("server"), &dir.path().join("policy")).unwrap();
    guard
        .prepare(&manifest(10), &"11".repeat(32), false)
        .unwrap();
    guard.write("state.json", &state()).unwrap();
    guard.commit(&manifest(10), &"11".repeat(32)).unwrap();
    fs::remove_file(guard.policy_root.join("package-floor.json")).unwrap();
    assert!(guard.prepare(&manifest(9), &"22".repeat(32), true).is_err());
}

#[test]
fn ownserver_os09_floor_survives_failed_update_state_restore_and_refuses_older_application() {
    let dir = tempfile::tempdir().unwrap();
    let guard = Guard::open(&dir.path().join("server"), &dir.path().join("policy")).unwrap();
    let digest = "11".repeat(32);
    let next = "22".repeat(32);
    guard.prepare(&manifest(10), &digest, false).unwrap();
    guard.write("state.json", &state()).unwrap();
    guard.commit(&manifest(10), &digest).unwrap();
    let committed: Value = guard.read("state.json").unwrap().unwrap();
    assert_eq!(committed["build_number"], 10);
    guard.prepare(&manifest(11), &next, false).unwrap();
    // The ordinary installer backs up only AFTER prepare. Its rollback may
    // restore the previous binary/state, but must not lower the separate floor.
    guard.write("state.json", &committed).unwrap();
    assert!(guard.prepare(&manifest(10), &digest, false).is_err());
    assert!(guard
        .prepare(&manifest(12), &"33".repeat(32), false)
        .is_err());
    guard.prepare(&manifest(11), &next, false).unwrap();
    assert_eq!(guard.floor().unwrap().unwrap().build_number, 11);
    assert_eq!(
        guard.read::<Value>("state.json").unwrap().unwrap()["registry_format"],
        GUARDED_FORMAT
    );
}

#[test]
fn ownserver_os09_legacy_adoption_is_explicit_and_existing_journal_must_be_recovered_first() {
    let dir = tempfile::tempdir().unwrap();
    let guard = Guard::open(&dir.path().join("server"), &dir.path().join("policy")).unwrap();
    guard.write("state.json", &state()).unwrap();
    let before = fs::read(guard.root.join("state.json")).unwrap();
    let digest = "11".repeat(32);
    assert!(guard.prepare(&manifest(10), &digest, false).is_err());
    assert_eq!(before, fs::read(guard.root.join("state.json")).unwrap());
    guard
        .write("journal.json", &json!({"fixture":"pending"}))
        .unwrap();
    assert!(guard.prepare(&manifest(10), &digest, true).is_err());
    fs::remove_file(guard.root.join("journal.json")).unwrap();
    guard.prepare(&manifest(10), &digest, true).unwrap();
    assert_eq!(
        guard.read::<Value>("state.json").unwrap().unwrap()["registry_format"],
        GUARDED_FORMAT
    );
    assert!(guard
        .prepare(&manifest(10), &"22".repeat(32), false)
        .is_err());
}

#[test]
fn ownserver_os09_policy_floor_is_outside_fresh_install_rollback_tree() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("server");
    let policy = dir.path().join("policy");
    let guard = Guard::open(&root, &policy).unwrap();
    guard
        .prepare(&manifest(10), &"11".repeat(32), false)
        .unwrap();
    drop(guard);
    // Exact owned temporary fixture, mirroring the legacy fresh-install rollback.
    fs::remove_dir(&root).unwrap();
    let guard = Guard::open(&root, &policy).unwrap();
    assert_eq!(guard.floor().unwrap().unwrap().build_number, 10);
    assert!(guard
        .prepare(&manifest(9), &"22".repeat(32), false)
        .is_err());
}
