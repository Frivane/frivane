use super::*;
use crate::profile::DRACUT_FILES;

fn dracut(explicit: bool) -> Fixture {
    let fixture = Fixture::new();
    let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    let mut owned = serde_json::Map::new();
    for path in DRACUT_FILES {
        let expected_mode =
            if path.ends_with("/module-setup.sh") || path.starts_with("/etc/kernel/postinst.d/") {
                0o755
            } else {
                0o644
            };
        fixture.put(path, b"dracut source fixture\n", expected_mode);
        owned.insert(path.to_string(), digest(b"dracut source fixture\n").into());
    }
    owner["owned"] = owned.into();
    if explicit {
        owner["boot_profile"] = "dracut-110-deb-local-v1".into();
    } else {
        owner.as_object_mut().unwrap().remove("boot_profile");
    }
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    fixture
}

#[test]
fn dracut_and_legacy_owner_provision_exact_elf_without_changing_history() {
    for explicit in [false, true] {
        let fixture = dracut(explicit);
        let original: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
        let source = fixture.source(&runtime_raw());
        fixture.provision(&source, &hash(&source).unwrap()).unwrap();
        checked(&fixture.root()).unwrap();
        let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
        assert!(owner
            .as_object_mut()
            .unwrap()
            .remove("removal_runtime")
            .is_some());
        assert_eq!(original, owner);
    }
}

#[test]
fn every_dracut_source_and_mode_is_required_before_legacy_transition() {
    for path in DRACUT_FILES {
        for damage in ["missing", "mode", "bytes"] {
            let fixture = dracut(false);
            let original = fixture.owner_raw();
            let source = fixture.source(&runtime_raw());
            if damage == "missing" {
                fs::remove_file(fixture.path(path)).unwrap();
            } else if damage == "mode" {
                fs::set_permissions(fixture.path(path), fs::Permissions::from_mode(0o600)).unwrap();
            } else {
                fs::write(fixture.path(path), b"changed source\n").unwrap();
            }
            assert!(
                fixture.provision(&source, &hash(&source).unwrap()).is_err(),
                "{path}"
            );
            assert_eq!(original, fixture.owner_raw());
            assert!(!fixture.path(VAULT).exists());
        }
    }
}

#[test]
fn dracut_closed_roster_rejects_missing_extra_mixed_and_invalid_profile() {
    for mutation in ["missing", "extra", "classic", "null", "unknown"] {
        let fixture = dracut(true);
        let source = fixture.source(&runtime_raw());
        let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
        match mutation {
            "missing" => {
                owner["owned"]
                    .as_object_mut()
                    .unwrap()
                    .remove(DRACUT_FILES[4]);
            }
            "extra" => {
                owner["owned"]["/etc/foreign"] = "a".repeat(64).into();
            }
            "classic" => {
                owner["boot_profile"] =
                    serde_json::from_slice::<serde_json::Value>(&Fixture::new().owner_raw())
                        .unwrap()["boot_profile"]
                        .clone();
            }
            "null" => {
                owner["boot_profile"] = serde_json::Value::Null;
            }
            _ => {
                owner["boot_profile"] = "dracut-111-deb-local-v1".into();
            }
        }
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
        assert!(
            fixture.provision(&source, &hash(&source).unwrap()).is_err(),
            "{mutation}"
        );
        assert!(!fixture.path(VAULT).exists());
    }
}

#[test]
fn dracut_pin_binds_roster_and_accepts_only_legitimate_inverse_phase_changes() {
    let fixture = dracut(false);
    let source = fixture.source(&runtime_raw());
    fixture.provision(&source, &hash(&source).unwrap()).unwrap();
    let original = fixture.owner_raw();
    for phase in ["uninstalling", "rolling_back", "removed", "rolled_back"] {
        let mut owner: serde_json::Value = serde_json::from_slice(&original).unwrap();
        owner["phase"] = phase.into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
        assert!(checked(&fixture.root()).is_ok(), "{phase}");
        owner["owned"][DRACUT_FILES[0]] = "0".repeat(64).into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
        assert!(checked(&fixture.root()).is_err());
    }
}
