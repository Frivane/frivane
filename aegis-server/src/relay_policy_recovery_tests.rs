use super::*;
use aegis_core::secure_channel::registry::DeviceRecord;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const NOW: u64 = 1_794_182_400;
const WEEK: u64 = 7 * 86400;

#[test]
fn recovery_cli_modes_are_exclusive_and_legacy_issuance_remains_available() {
    use clap::Parser;
    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        enrollment: crate::enrollment_service::EnrollmentArgs,
    }
    assert!(Cli::try_parse_from(["test", "recover", "--config", "/authority.toml"]).is_ok());
    assert!(Cli::try_parse_from([
        "test",
        "recover",
        "--config",
        "/authority.toml",
        "--dry-run",
        "--apply"
    ])
    .is_err());
    for mode in ["--dry-run", "--apply"] {
        assert!(Cli::try_parse_from([
            "test",
            "recover",
            "--config",
            "/authority.toml",
            mode,
            "--ttl-secs",
            "900",
            "--expected-now-unix-secs",
            "1794182400",
            "--expected-snapshot-sha256",
            &"11".repeat(32)
        ])
        .is_ok());
    }
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn initial(path: &Path) -> DeviceRegistry {
    let mut old = DeviceRegistry::new(NOW - WEEK, 900).unwrap();
    old.devices.push(DeviceRecord {
        device_id: "revoked-device".into(),
        certificate_sha256: "11".repeat(32),
        not_after_unix_secs: NOW + WEEK,
        revoked: false,
    });
    registry::publish_snapshot(path, &old).unwrap();
    old
}

fn interrupted(path: &Path) -> DeviceRegistry {
    let mut next = initial(path);
    next.generation += 1;
    next.devices[0].revoked = true;
    // Deterministic power-loss cut: pending fsynced, floor fsynced, snapshot
    // rename not performed. No live services, sleeps or filesystem fault hooks.
    private_write(
        &registry::pending_path(path),
        &serde_json::to_vec(&next).unwrap(),
    );
    let floor = serde_json::json!({
        "version": 1, "generation": next.generation,
        "snapshot_sha256": hex::encode(registry::registry_digest(&next).unwrap()),
    });
    private_write(
        &registry::floor_path(path),
        &serde_json::to_vec(&floor).unwrap(),
    );
    next
}

fn files(path: &Path) -> Vec<(String, Vec<u8>, u64)> {
    let mut files: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).unwrap(),
                entry.metadata().unwrap().ino(),
            )
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

#[test]
fn reboot_after_seven_days_is_closed_until_explicit_recovery_and_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let committed = interrupted(&path);
    // RED reproduction: old startup and stage paths cannot progress.
    assert!(DeviceRegistry::load(&path).is_err());
    assert!(crate::devices::refresh_registry(&path, 900).is_err());
    let before = files(&path);
    let plan = recover(&path, 900, NOW, None, false, || Ok(NOW)).unwrap();
    assert!(!plan.applied);
    assert_eq!(
        before,
        files(&path),
        "dry-run must not create, replace or delete files"
    );
    assert_eq!(plan.selected_generation, committed.generation);
    let report = recover(
        &path,
        900,
        NOW,
        Some(&plan.selected_snapshot_sha256),
        true,
        || Ok(NOW),
    )
    .unwrap();
    assert!(report.applied);
    let restored = DeviceRegistry::load(&path).unwrap();
    assert_eq!(restored.generation, committed.generation + 1);
    assert!(
        restored.devices[0].revoked,
        "recovery must never revive revoked devices"
    );
    assert_eq!(
        restored.devices[0].not_after_unix_secs,
        committed.devices[0].not_after_unix_secs
    );
    assert_eq!(restored.validity.unwrap().expires_at_unix_secs, NOW + 900);
    assert!(!registry::pending_path(&path).exists());
    // Runtime rejection of the expired intermediate pair and acceptance after
    // explicit refresh are covered inside aegis-core's registry storage tests.
}

#[test]
fn recovery_refuses_forged_rolled_back_missing_floor_and_partial_publication() {
    for fault in [
        "forged-floor",
        "rolled-back-floor",
        "missing-floor",
        "partial-pending",
        "missing-pending",
        "issuance-barrier",
        "pre-floor-pending",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.json");
        let old = initial(&path);
        let old_floor = fs::read(registry::floor_path(&path)).unwrap();
        let mut next = old.clone();
        next.generation += 1;
        next.devices[0].revoked = true;
        registry::publish_snapshot(&path, &next).unwrap();
        match fault {
            "forged-floor" => {
                let mut floor: serde_json::Value = serde_json::from_slice(&old_floor).unwrap();
                floor["generation"] = next.generation.into();
                floor["snapshot_sha256"] = "ff".repeat(32).into();
                private_write(
                    &registry::floor_path(&path),
                    &serde_json::to_vec(&floor).unwrap(),
                );
            }
            "rolled-back-floor" => private_write(&registry::floor_path(&path), &old_floor),
            "missing-floor" => fs::remove_file(registry::floor_path(&path)).unwrap(),
            "partial-pending" => private_write(&registry::pending_path(&path), b"{\"generation\":"),
            "missing-pending" => private_write(&path, &serde_json::to_vec(&old).unwrap()),
            "issuance-barrier" => private_write(&registry::issuance_pending_path(&path), b"{}"),
            "pre-floor-pending" => {
                next.generation += 1;
                private_write(
                    &registry::pending_path(&path),
                    &serde_json::to_vec(&next).unwrap(),
                );
            }
            _ => unreachable!(),
        }
        let before = files(&path);
        assert!(
            recover(&path, 900, NOW, None, false, || Ok(NOW)).is_err(),
            "{fault}"
        );
        assert!(
            recover(&path, 900, NOW, Some(&"00".repeat(32)), true, || Ok(NOW)).is_err(),
            "{fault}"
        );
        assert_eq!(before, files(&path), "{fault} changed files");
    }
}

#[test]
fn recovery_refuses_clock_skew_future_policy_bad_ttl_and_stale_selection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    interrupted(&path);
    let plan = recover(&path, 900, NOW, None, false, || Ok(NOW)).unwrap();
    for (ttl, expected, clock, hash) in [
        (900, NOW, NOW + WEEK, plan.selected_snapshot_sha256.as_str()),
        (900, NOW + WEEK, NOW, plan.selected_snapshot_sha256.as_str()),
        (0, NOW, NOW, plan.selected_snapshot_sha256.as_str()),
        (3601, NOW, NOW, plan.selected_snapshot_sha256.as_str()),
        (900, NOW, NOW, "wrong-selection"),
    ] {
        let before = files(&path);
        assert!(recover(&path, ttl, expected, Some(hash), true, || Ok(clock)).is_err());
        assert_eq!(before, files(&path));
    }
    recover(
        &path,
        900,
        NOW,
        Some(&plan.selected_snapshot_sha256),
        true,
        || Ok(NOW),
    )
    .unwrap();
    let before = files(&path);
    assert!(recover(
        &path,
        900,
        NOW,
        Some(&plan.selected_snapshot_sha256),
        true,
        || Ok(NOW)
    )
    .is_err());
    assert_eq!(before, files(&path));
    // Even a close (<60s) operator/host skew must not renew a future-issued policy.
    assert!(recover(&path, 900, NOW - 1, None, false, || Ok(NOW - 1)).is_err());
    assert_eq!(before, files(&path));
}

#[test]
fn dry_run_on_missing_state_does_not_create_a_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    assert!(recover(&path, 900, NOW, None, false, || Ok(NOW)).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn interrupted_recovery_before_refresh_remains_expired_and_can_be_resumed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let selected = interrupted(&path);
    let digest = hex::encode(registry::registry_digest(&selected).unwrap());
    // Crash after completing the old floor but before reissuing validity.
    {
        let transaction = RegistryTransaction::begin(&path).unwrap();
        transaction.recover_snapshot(&digest).unwrap();
    }
    assert_eq!(
        registry::registry_digest(&DeviceRegistry::load(&path).unwrap()).unwrap(),
        registry::registry_digest(&selected).unwrap()
    );
    assert!(!registry::pending_path(&path).exists());
    let plan = recover(&path, 900, NOW, None, false, || Ok(NOW)).unwrap();
    assert_eq!(plan.selected_snapshot_sha256, digest);
    recover(&path, 900, NOW, Some(&digest), true, || Ok(NOW)).unwrap();
    assert_eq!(
        DeviceRegistry::load(&path).unwrap().generation,
        selected.generation + 1
    );
}

#[test]
fn recovery_finishes_cleanup_after_snapshot_rename_without_reverting_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let selected = interrupted(&path);
    private_write(&path, &serde_json::to_vec(&selected).unwrap());
    // Pair is now consistent, but a crash left its journal cleanup undone.
    assert!(RegistryTransaction::begin(&path).unwrap().load().is_err());
    let before = files(&path);
    let plan = recover(&path, 900, NOW, None, false, || Ok(NOW)).unwrap();
    assert_eq!(before, files(&path));
    recover(
        &path,
        900,
        NOW,
        Some(&plan.selected_snapshot_sha256),
        true,
        || Ok(NOW),
    )
    .unwrap();
    assert!(!registry::pending_path(&path).exists());
    let restored = DeviceRegistry::load(&path).unwrap();
    assert_eq!(restored.generation, selected.generation + 1);
    assert!(restored.devices[0].revoked);
}

#[test]
fn crashed_refresh_resumes_the_committed_successor_without_a_second_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let predecessor = initial(&path);
    let mut successor = predecessor.clone();
    successor.refresh_validity(NOW, 900).unwrap();
    let expected = hex::encode(registry::registry_digest(&predecessor).unwrap());
    // Floor and pending already commit the refresh; the snapshot rename did not happen.
    private_write(&path, &serde_json::to_vec(&predecessor).unwrap());
    private_write(
        &registry::pending_path(&path),
        &serde_json::to_vec(&successor).unwrap(),
    );
    let floor = serde_json::json!({
        "version": 1,
        "generation": successor.generation,
        "snapshot_sha256": hex::encode(registry::registry_digest(&successor).unwrap()),
    });
    private_write(
        &registry::floor_path(&path),
        &serde_json::to_vec(&floor).unwrap(),
    );
    let report = recover(&path, 900, NOW, Some(&expected), true, || Ok(NOW)).unwrap();
    assert!(report.applied);
    assert_eq!(report.selected_snapshot_sha256, expected);
    assert_eq!(report.new_generation, successor.generation);
    let restored = DeviceRegistry::load(&path).unwrap();
    assert_eq!(restored.generation, successor.generation);
    assert!(!restored.devices[0].revoked);
    assert_eq!(restored.validity.unwrap().expires_at_unix_secs, NOW + 900);
    assert!(!registry::pending_path(&path).exists());
    let again = files(&path);
    assert!(recover(&path, 900, NOW, Some(&expected), true, || Ok(NOW)).is_err());
    assert_eq!(again, files(&path));
}

#[test]
fn old_hash_does_not_finish_a_floor_that_changes_device_membership() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let predecessor = initial(&path);
    let mut successor = predecessor.clone();
    successor.refresh_validity(NOW, 900).unwrap();
    successor.devices[0].revoked = true;
    let expected = hex::encode(registry::registry_digest(&predecessor).unwrap());
    private_write(&path, &serde_json::to_vec(&predecessor).unwrap());
    private_write(
        &registry::pending_path(&path),
        &serde_json::to_vec(&successor).unwrap(),
    );
    let floor = serde_json::json!({
        "version": 1,
        "generation": successor.generation,
        "snapshot_sha256": hex::encode(registry::registry_digest(&successor).unwrap()),
    });
    private_write(
        &registry::floor_path(&path),
        &serde_json::to_vec(&floor).unwrap(),
    );
    let before = files(&path);
    assert!(recover(&path, 900, NOW, Some(&expected), true, || Ok(NOW)).is_err());
    assert_eq!(before, files(&path));
    assert!(DeviceRegistry::load(&path).is_err());
}

#[test]
fn inspection_refuses_busy_lock_and_unsafe_pending_without_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let selected = interrupted(&path);
    let before = files(&path);
    let writer = RegistryTransaction::begin(&path).unwrap();
    assert!(recover(&path, 900, NOW, None, false, || Ok(NOW)).is_err());
    drop(writer);
    assert_eq!(before, files(&path));
    let other = dir.path().join("other.json");
    private_write(&other, &serde_json::to_vec(&selected).unwrap());
    fs::remove_file(registry::pending_path(&path)).unwrap();
    std::os::unix::fs::symlink(&other, registry::pending_path(&path)).unwrap();
    assert!(recover(&path, 900, NOW, None, false, || Ok(NOW)).is_err());
    assert!(recover(
        &path,
        900,
        NOW,
        Some(&hex::encode(registry::registry_digest(&selected).unwrap())),
        true,
        || Ok(NOW)
    )
    .is_err());
    assert_eq!(
        fs::read(&other).unwrap(),
        serde_json::to_vec(&selected).unwrap()
    );
}
