//! Match the real Store's private-directory and published-file custody contract.
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_fixture_matches_real_route_journal_writer_contract() {
    let dir = private_dir();
    let config = settings(dir.path());
    publish(&config, &plan(14));
    let uid = unsafe { libc::geteuid() };
    let directory = fs::metadata(dir.path()).unwrap();
    assert_eq!(directory.mode() & 0o7777, 0o700);
    assert_eq!(directory.uid(), uid);
    let plan_meta = fs::symlink_metadata(&config.plan_file).unwrap();
    assert!(plan_meta.is_file());
    assert_eq!(plan_meta.mode() & 0o7777, 0o644);
    assert_eq!(plan_meta.uid(), uid);
    assert_eq!(plan_meta.nlink(), 1);
    let mut store = store::Store::open(&config).unwrap();
    assert!(tick(&mut store, Instant::now(), 0).alias.is_some());
    for path in [
        &config.state_file,
        &config.state_file.with_extension("lock"),
    ] {
        let meta = fs::symlink_metadata(path).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.nlink(), 1);
    }
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(&config.state_file).unwrap()).unwrap();
    use sha2::{Digest, Sha256};
    assert_eq!(
        journal,
        serde_json::json!({
            "schema":"aegis.own-server.route-runtime.v1",
            "plan_sha256":hex::encode(Sha256::digest(fs::read(&config.plan_file).unwrap())),
            "last_wall":1000,"last_boot_secs":500,"dirty":false,"retired":false,
        })
    );
}

#[test]
fn ownserver_rotation2_public_or_group_accessible_state_directory_still_refuses() {
    for mode in [0o755, 0o750, 0o770] {
        let dir = private_dir();
        let config = settings(dir.path());
        publish(&config, &plan(14));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        // Writable ancestry is rejected by trusted_parent before Store's
        // stricter exact-0700 check handles read/execute-only group access.
        let kind = if mode & 0o022 != 0 {
            io::ErrorKind::InvalidInput
        } else {
            io::ErrorKind::PermissionDenied
        };
        assert!(matches!(store::Store::open(&config),Err(e) if e.kind()==kind));
        assert!(!config.state_file.exists());
        assert!(!config.state_file.with_extension("lock").exists());
    }
}

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_mutable_plan_and_nonprivate_journal_still_refuse() {
    let dir = private_dir();
    let config = settings(dir.path());
    publish(&config, &plan(14));
    let mut store = store::Store::open(&config).unwrap();
    fs::set_permissions(&config.plan_file, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(store
        .tick_with_clock(Instant::now(), unsafe { libc::geteuid() }, || panic!(
            "invalid plan custody must refuse before sampling"
        ))
        .is_err());
    assert!(!config.state_file.exists());
    fs::set_permissions(&config.plan_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(tick(&mut store, Instant::now(), 0).alias.is_some());
    drop(store);
    fs::set_permissions(&config.state_file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(
        matches!(store::Store::open(&config),Err(e) if e.kind()==io::ErrorKind::PermissionDenied)
    );
}
