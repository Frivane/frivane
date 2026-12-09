use super::*;
use aegis_core::brain::carrier_failover::{CarrierFailover, CarrierOutcome, NetworkKey};
use std::time::Instant;

#[cfg(unix)]
#[test]
fn reset_rotates_salt_and_removes_only_memory_records() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let now = SystemTime::now();
    let salt = network_salt(dir.path(), now).unwrap();
    let instant = Instant::now();
    let key = NetworkKey::derive(&salt, &[b"synthetic-network"]);
    let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
    brain.record(key, 1, CarrierOutcome::Opened, instant);
    store_memory(dir.path(), &[1; 32], &brain, instant).unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(outside.path(), b"keep outside").unwrap();
    std::os::unix::fs::symlink(outside.path(), memory_file(dir.path(), &[2; 32])).unwrap();
    std::fs::write(dir.path().join("notes.json"), b"keep notes").unwrap();
    reset_memory(dir.path(), now).unwrap();
    assert_ne!(network_salt(dir.path(), now).unwrap(), salt);
    assert!(!memory_file(dir.path(), &[1; 32]).exists());
    assert!(std::fs::symlink_metadata(memory_file(dir.path(), &[2; 32])).is_err());
    assert_eq!(std::fs::read(outside.path()).unwrap(), b"keep outside");
    assert_eq!(
        std::fs::read(dir.path().join("notes.json")).unwrap(),
        b"keep notes"
    );
    assert_eq!(
        std::fs::metadata(dir.path().join("network-salt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn memory_read_refuses_public_permissions_and_extra_links() {
    use std::os::unix::fs::PermissionsExt;
    for hard_link in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
        brain.record(
            NetworkKey::derive(&[3; 32], &[b"synthetic"]),
            1,
            CarrierOutcome::Opened,
            now,
        );
        store_memory(dir.path(), &[1; 32], &brain, now).unwrap();
        let path = memory_file(dir.path(), &[1; 32]);
        if hard_link {
            std::fs::hard_link(&path, dir.path().join("other-link")).unwrap();
        } else {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let mut restored = CarrierFailover::new(Default::default(), 2).unwrap();
        assert!(load_memory(dir.path(), &[1; 32], &mut restored, now).is_err());
        assert_eq!(restored.remembered_networks(), 0);
    }
}

/// Остатки имитируют остановку процесса между sync_all и rename.
#[test]
fn reset_and_rotation_remove_interrupted_writes_but_keep_unrelated_names() {
    for rotation in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let salt = network_salt(dir.path(), now).unwrap();
        let instant = Instant::now();
        let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
        brain.record(
            NetworkKey::derive(&salt, &[b"synthetic"]),
            1,
            CarrierOutcome::Opened,
            instant,
        );
        let identity = [1; 32];
        store_memory(dir.path(), &identity, &brain, instant).unwrap();
        let memory_temp = dir
            .path()
            .join(format!(".{}.0123456789abcdef.tmp", hex::encode(identity)));
        let salt_temp = dir.path().join(".network-salt.0123456789abcdef.tmp");
        std::fs::copy(memory_file(dir.path(), &identity), &memory_temp).unwrap();
        std::fs::copy(dir.path().join("network-salt"), &salt_temp).unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), b"keep outside").unwrap();
        let link = dir.path().join(".network-salt.0000000000000000.tmp");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        let unrelated = [
            ".network-salt.0123456789abcde.tmp".to_owned(),
            ".network-salt.1123456789ABCDEF.tmp".to_owned(),
            format!(".{}.0123456789abcdef.tmp.extra", hex::encode(identity)),
            format!(".{}.0123456789abcdef.tmp", "a".repeat(63)),
            "notes.json".to_owned(),
        ];
        for name in &unrelated {
            std::fs::write(dir.path().join(name), b"keep").unwrap();
        }
        if rotation {
            assert_ne!(
                network_salt(dir.path(), now + NETWORK_SALT_ROTATION).unwrap(),
                salt
            );
        } else {
            reset_memory(dir.path(), now).unwrap();
            assert_ne!(network_salt(dir.path(), now).unwrap(), salt);
        }
        assert!(!memory_temp.exists());
        assert!(!salt_temp.exists());
        assert!(std::fs::symlink_metadata(link).is_err());
        assert!(!memory_file(dir.path(), &identity).exists());
        assert_eq!(std::fs::read(outside.path()).unwrap(), b"keep outside");
        for name in unrelated {
            assert_eq!(std::fs::read(dir.path().join(name)).unwrap(), b"keep");
        }
    }
}

#[test]
fn reset_and_rotation_refuse_when_an_interrupted_write_cannot_be_removed() {
    for rotation in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        network_salt(dir.path(), now).unwrap();
        let blocked = dir.path().join(".network-salt.0123456789abcdef.tmp");
        std::fs::create_dir(&blocked).unwrap();
        let refused = if rotation {
            network_salt(dir.path(), now + NETWORK_SALT_ROTATION).is_err()
        } else {
            reset_memory(dir.path(), now).is_err()
        };
        assert!(refused);
        assert!(blocked.is_dir());
    }
}
