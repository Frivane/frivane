#![cfg(unix)]
#[path = "../../aegis-client/src/openwrt_ready.rs"]
mod marker;
use std::os::unix::fs::PermissionsExt;

#[test]
fn client_readiness_marker_is_atomic_and_private() {
    assert!(marker::notify().is_ok());
    let path = std::env::temp_dir().join(format!("aegis-ready-test-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    marker::publish(&path, 123, 456, "fixture-boot").unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path.join("ready.json")).unwrap()).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"pid":123,"start_time":456,"boot_id":"fixture-boot"})
    );
    marker::publish(&path, 124, 789, "fixture-boot").unwrap();
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(marker::publish(&path, 125, 1, "fixture-boot").is_err());
    std::fs::remove_dir_all(path).unwrap();
}
