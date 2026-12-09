use super::*;
use crate::carrier_memory::{prepare_directory, tests::private_temp};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::time::{Duration, UNIX_EPOCH};

fn tree(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let container = private_temp(label, 0o700);
    // SAFETY: geteuid has no preconditions.
    let directory = prepare_directory(&container, unsafe { libc::geteuid() }).unwrap();
    (container, directory)
}

#[test]
fn reopening_app_group_memory_keeps_the_network_key_and_private_salt() {
    let (container, directory) = tree("salt-reopen");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let first = load(&directory, now).unwrap();
    let again = load(&directory, now + Duration::from_secs(10)).unwrap();
    assert_eq!(
        first, again,
        "a provider restart must preserve the network key"
    );
    assert_ne!(first, [0; 32]);
    let meta = std::fs::symlink_metadata(directory.join("network-salt")).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let key = aegis_core::brain::carrier_failover::NetworkKey::derive(&first, &[b"test-network"]);
    assert_eq!(
        key,
        aegis_core::brain::carrier_failover::NetworkKey::derive(&again, &[b"test-network"])
    );
    std::fs::remove_dir_all(container).unwrap();
}

#[test]
fn substituted_or_corrupt_salt_is_refused_without_replacement() {
    let (container, directory) = tree("salt-refused");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let path = directory.join("network-salt");
    let outside = container.join("untouched");
    std::fs::write(&outside, b"keep").unwrap();
    symlink(&outside, &path).unwrap();
    assert!(load(&directory, now).is_err());
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"short").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load(&directory, now).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"short");
    std::fs::remove_file(&path).unwrap();
    load(&directory, now).unwrap();
    std::fs::hard_link(&path, container.join("extra-link")).unwrap();
    assert!(load(&directory, now).is_err());
    std::fs::remove_file(container.join("extra-link")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(&directory, now).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4600)).unwrap();
    assert!(load(&directory, now).is_err());
    std::fs::remove_dir_all(container).unwrap();
}

#[test]
fn rotating_old_salt_forgets_only_memory_records() {
    let (container, directory) = tree("salt-rotation");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let first = load(&directory, now).unwrap();
    let memory = directory.join(format!("{}.json", "a".repeat(64)));
    std::fs::write(&memory, b"stale memory").unwrap();
    let unrelated = directory.join("keep");
    std::fs::write(&unrelated, b"keep").unwrap();
    let rotated = load(
        &directory,
        now + aegis_client::carrier_session::NETWORK_SALT_ROTATION,
    )
    .unwrap();
    assert_ne!(first, rotated);
    assert!(!memory.exists());
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"keep");
    std::fs::remove_dir_all(container).unwrap();
}

#[test]
fn a_fresh_controller_reuses_the_previous_networks_breaker_after_reopening_the_salt() {
    use aegis_core::brain::carrier_failover::{
        CarrierFailover, CarrierFailoverSettings, CarrierOutcome, CarrierSignal, NetworkKey,
    };
    let (container, directory) = tree("salt-memory-restart");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let instant = std::time::Instant::now();
    let key = NetworkKey::derive(
        &load(&directory, now).unwrap(),
        &[b"synthetic-access-network"],
    );
    let policy = CarrierFailoverSettings {
        persistent_network_salt: true,
        ..Default::default()
    };
    let mut previous = CarrierFailover::new(policy.clone(), 2).unwrap();
    previous.record(
        key,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialRefused),
        instant,
    );
    let identity = [7; 32];
    aegis_client::carrier_session::store_memory(&directory, &identity, &previous, instant).unwrap();
    drop(previous);
    let reopened = NetworkKey::derive(
        &load(&directory, now + Duration::from_secs(1)).unwrap(),
        &[b"synthetic-access-network"],
    );
    let mut restarted = CarrierFailover::new(policy, 2).unwrap();
    assert!(aegis_client::carrier_session::load_memory(
        &directory,
        &identity,
        &mut restarted,
        instant
    )
    .unwrap());
    assert_eq!(restarted.plan(reopened, instant).order, vec![1, 0]);
    std::fs::remove_dir_all(container).unwrap();
}
