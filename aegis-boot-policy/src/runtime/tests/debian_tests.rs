use super::*;
use crate::debian13::policy;

fn debian() -> Fixture {
    let fixture = Fixture::new();
    let (owner, files) = policy::tests::shared_fixture();
    for (path, (bytes, mode)) in files {
        fixture.put(&path, &bytes, mode);
    }
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    fixture
}
#[test]
fn debian_uses_the_same_custody_owner_and_preserves_its_original_receipt() {
    let fixture = debian();
    let original: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    let source = fixture.source(&runtime_raw());
    fixture.provision(&source, &hash(&source).unwrap()).unwrap();
    checked(&fixture.root()).unwrap();
    let mut after: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    assert!(after
        .as_object_mut()
        .unwrap()
        .remove("removal_runtime")
        .is_some());
    assert_eq!(after, original);
}
#[test]
fn every_debian_source_role_mode_and_byte_is_required_before_custody() {
    for path in policy::PATHS {
        for damage in ["missing", "mode", "bytes"] {
            let fixture = debian();
            let original = fixture.owner_raw();
            match damage {
                "missing" => fs::remove_file(fixture.path(path)).unwrap(),
                "mode" => {
                    fs::set_permissions(fixture.path(path), fs::Permissions::from_mode(0o644))
                        .unwrap()
                }
                _ => fs::write(fixture.path(path), b"foreign source").unwrap(),
            }
            let source = fixture.source(&runtime_raw());
            assert!(
                fixture.provision(&source, &hash(&source).unwrap()).is_err(),
                "{path} {damage}"
            );
            assert_eq!(fixture.owner_raw(), original);
            assert!(!fixture.path(VAULT).exists());
        }
    }
}
#[test]
fn debian_pin_binds_loader_backups_and_images_across_inverse_phases() {
    let fixture = debian();
    let source = fixture.source(&runtime_raw());
    fixture.provision(&source, &hash(&source).unwrap()).unwrap();
    let original: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    for phase in ["uninstalling", "rolling_back", "removed", "rolled_back"] {
        let mut value = original.clone();
        value["phase"] = phase.into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&value).unwrap(), 0o600);
        checked(&fixture.root()).unwrap();
        value["before"]["/etc/default/grub"] = "f".repeat(64).into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&value).unwrap(), 0o600);
        assert!(checked(&fixture.root()).is_err());
    }
}
