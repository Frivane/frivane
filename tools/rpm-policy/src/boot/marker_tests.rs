use super::{observation_place, OBSERVATION_DIR, OBSERVATION_LEAF, UNIT};

#[test]
fn boot_observation_is_not_hidden_by_switch_root() {
    assert_eq!(observation_place().unwrap(), ("/run", "aegis-alma"));
    assert_eq!(OBSERVATION_DIR, "/run/aegis-alma");
    assert_eq!(OBSERVATION_LEAF, "boot-observation.json");
    assert!(!OBSERVATION_DIR.split('/').any(|part| part == "initramfs"));
    assert!(UNIT.contains("Before=initrd-switch-root.service"));
}
