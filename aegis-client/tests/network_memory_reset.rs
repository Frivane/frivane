//! Проверка публичной команды: сброс до запуска клиента, без сетевых обращений.
#[cfg(unix)]
#[test]
fn reset_command_forgets_the_network_and_preserves_unrelated_files() {
    use aegis_client::carrier_session::{memory_file, network_salt, store_memory};
    use aegis_core::brain::carrier_failover::{CarrierFailover, CarrierOutcome, NetworkKey};
    use std::{
        os::unix::fs::PermissionsExt,
        process::Command,
        time::{Instant, SystemTime},
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let salt = network_salt(dir.path(), SystemTime::now()).unwrap();
    let now = Instant::now();
    let mut controller = CarrierFailover::new(Default::default(), 2).unwrap();
    controller.record(
        NetworkKey::derive(&salt, &[b"synthetic"]),
        1,
        CarrierOutcome::Opened,
        now,
    );
    store_memory(dir.path(), &[1; 32], &controller, now).unwrap();
    std::fs::write(dir.path().join("notes"), b"keep").unwrap();
    let memory_temp = dir
        .path()
        .join(format!(".{}.0123456789abcdef.tmp", hex::encode([1; 32])));
    let salt_temp = dir.path().join(".network-salt.0123456789abcdef.tmp");
    std::fs::copy(memory_file(dir.path(), &[1; 32]), &memory_temp).unwrap();
    std::fs::copy(dir.path().join("network-salt"), &salt_temp).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_aegis-client"))
        .args(["network-memory", "reset", "--directory"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!memory_file(dir.path(), &[1; 32]).exists());
    assert!(!memory_temp.exists());
    assert!(!salt_temp.exists());
    assert_ne!(network_salt(dir.path(), SystemTime::now()).unwrap(), salt);
    assert_eq!(std::fs::read(dir.path().join("notes")).unwrap(), b"keep");
}
