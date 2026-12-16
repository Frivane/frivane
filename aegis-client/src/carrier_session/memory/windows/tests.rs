use super::*;
use aegis_core::brain::carrier_failover::{CarrierOutcome, NetworkKey};

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("memory");
    assert!(private_directory(&dir));
    (temp, dir)
}

#[test]
fn salt_rotation_and_reset_preserve_unrelated_files() {
    let (_temp, dir) = fixture();
    let now = SystemTime::now();
    let salt = network_salt(&dir, now).unwrap();
    assert_eq!(stored_network_salt(&dir).unwrap(), salt);
    assert_eq!(network_salt(&dir, now).unwrap(), salt);
    let instant = Instant::now();
    let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
    brain.record(
        NetworkKey::derive(&salt, &[b"fixture"]),
        1,
        CarrierOutcome::Opened,
        instant,
    );
    store_memory(&dir, &[1; 32], &brain, instant).unwrap();
    std::fs::write(dir.join("notes.json"), b"unrelated").unwrap();
    let staging = dir.join(".aegis-0123456789abcdef0123456789abcdef.tmp");
    std::fs::write(&staging, b"interrupted write").unwrap();
    let rotated = network_salt(&dir, now + NETWORK_SALT_ROTATION).unwrap();
    assert_ne!(rotated, salt);
    assert!(!memory_file(&dir, &[1; 32]).exists());
    assert!(!staging.exists());
    reset_memory(&dir, now).unwrap();
    assert_ne!(stored_network_salt(&dir).unwrap(), rotated);
    assert_eq!(std::fs::read(dir.join("notes.json")).unwrap(), b"unrelated");
}

#[test]
fn memory_roundtrip_and_extra_link_refusal() {
    let (_temp, dir) = fixture();
    let now = Instant::now();
    let mut brain = CarrierFailover::new(Default::default(), 2).unwrap();
    brain.record(
        NetworkKey::derive(&[3; 32], &[b"fixture"]),
        1,
        CarrierOutcome::Opened,
        now,
    );
    store_memory(&dir, &[1; 32], &brain, now).unwrap();
    let mut restored = CarrierFailover::new(Default::default(), 2).unwrap();
    assert!(load_memory_inner(&dir, &[1; 32], &mut restored, now).unwrap());
    assert_eq!(restored.remembered_networks(), 1);
    let path = memory_file(&dir, &[1; 32]);
    std::fs::hard_link(&path, dir.join("outside-record-set")).unwrap();
    let mut refused = CarrierFailover::new(Default::default(), 2).unwrap();
    assert!(load_memory_inner(&dir, &[1; 32], &mut refused, now).is_err());
    assert_eq!(refused.remembered_networks(), 0);
    assert!(store_memory(&dir, &[1; 32], &brain, now).is_err());
}

#[test]
fn malformed_salt_and_relative_directory_are_refused() {
    let (_temp, dir) = fixture();
    windows_file::write_private_new(&dir.join(NETWORK_SALT_NAME), b"short", false).unwrap();
    assert!(network_salt(&dir, SystemTime::now()).is_err());
    assert!(!private_directory(Path::new("relative-memory")));
}

#[test]
fn broad_read_acl_is_not_accepted_as_private_memory() {
    let (_temp, dir) = fixture();
    let path = dir.join(NETWORK_SALT_NAME);
    // LocalService is an additional reader, even when the parent is private.
    windows_file::write_private_new(&path, &[1; 40], true).unwrap();
    assert!(network_salt(&dir, SystemTime::now()).is_err());
}
