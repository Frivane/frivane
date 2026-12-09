//! A shared forced SSH key retains the old exact policy command. It never
//! becomes a shell command, a peer-selected path, or a general exporter.
use super::*;

#[test]
fn floor_ssh_export_preserves_exact_legacy_command_and_refuses_extensions() {
    let registry = Some(std::path::Path::new("/configured/registry.json"));
    assert!(exports_policy(true, Some(crate::device_policy::REMOTE_COMMAND), registry).unwrap());
    assert!(!exports_policy(true, Some(SSH_COMMAND), registry).unwrap());
    assert!(!exports_policy(false, None, None).unwrap());
    assert!(exports_policy(false, None, registry).is_err());
    assert!(exports_policy(true, Some(crate::device_policy::REMOTE_COMMAND), None).is_err());
    for command in [
        None,
        Some(""),
        Some("aegis-device-policy-v1 --registry /other"),
        Some("aegis-device-policy-v1\naegis-inner-kx-floor-v1"),
        Some("aegis-inner-kx-floor-v1; false"),
        Some("aegis-inner-kx-floor-v2"),
    ] {
        assert!(exports_policy(true, command, registry).is_err());
    }
}
