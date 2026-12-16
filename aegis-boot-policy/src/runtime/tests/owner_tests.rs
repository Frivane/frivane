use super::*;

#[test]
fn migration_preserves_owned_and_unknown_history() {
    let fixture = Fixture::new();
    let raw = runtime_raw();
    let source = fixture.source(&raw);
    let before: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    fixture.provision(&source, &digest(&raw)).unwrap();
    let mut after: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    let pin = after
        .as_object_mut()
        .unwrap()
        .remove("removal_runtime")
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(pin["binary_sha256"], digest(&raw));
    assert_eq!(pin["protocol"], crate::RUNTIME_PROTOCOL);
}

#[test]
fn owner_cas_phase_schema_and_immutable_identity_are_mandatory() {
    let fixture = Fixture::new();
    let raw = runtime_raw();
    let source = fixture.source(&raw);
    let original = fixture.owner_raw();
    assert!(provision_with(
        &fixture.root(),
        source.as_raw_fd(),
        &digest(&raw),
        &"a".repeat(64),
        false,
        |_| Ok(())
    )
    .is_err());
    for (field, value) in [
        ("schema", "unknown"),
        ("boot_profile", "other"),
        ("phase", "uninstalling"),
        ("phase", "removed"),
        ("applied_boot_id", "bad"),
    ] {
        let mut owner: serde_json::Value = serde_json::from_slice(&original).unwrap();
        owner[field] = value.into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
        assert!(
            fixture.provision(&source, &digest(&raw)).is_err(),
            "{field} {value}"
        );
        assert!(!fixture.path(VAULT).exists());
    }
}

#[test]
fn every_owned_file_and_owner_mode_are_verified_before_writes() {
    for path in state::CLASSIC_FILES {
        let fixture = Fixture::new();
        let source = fixture.source(&runtime_raw());
        fs::remove_file(fixture.path(path)).unwrap();
        assert!(
            fixture.provision(&source, &hash(&source).unwrap()).is_err(),
            "{path}"
        );
        assert!(!fixture.path(VAULT).exists());
    }
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    fs::set_permissions(
        fixture.path(state::MANIFEST),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_err());
}

#[test]
fn duplicate_owner_keys_at_every_depth_are_rejected_without_normalisation() {
    let fixture = Fixture::new();
    let original = String::from_utf8(fixture.owner_raw()).unwrap();
    for raw in [
        original.replacen("{", "{\"schema\":\"aegis_initrd_policy_owner_v1\",", 1),
        original.replace("\"detector\":{}", "\"detector\":{\"x\":1,\"x\":2}"),
        original.replace("\"keep\":[", "\"x\":1,\"x\":2,\"keep\":["),
    ] {
        fixture.put(state::MANIFEST, raw.as_bytes(), 0o600);
        assert!(Owner::load(&fixture.root()).is_err());
        assert_eq!(fixture.owner_raw(), raw.as_bytes());
    }
}

#[test]
fn changed_owner_binding_and_old_protocol_cannot_be_rebound() {
    for field in [
        "owner_binding_sha256",
        "protocol",
        "binary_sha256",
        "unknown",
    ] {
        let fixture = Fixture::new();
        let source = fixture.source(&runtime_raw());
        let hash = hash(&source).unwrap();
        fixture.provision(&source, &hash).unwrap();
        let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
        owner["removal_runtime"][field] = "changed".into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
        assert!(fixture.provision(&source, &hash).is_err(), "{field}");
        assert!(checked(&fixture.root()).is_err());
    }
}

#[test]
fn owner_for_the_other_supported_architecture_is_not_migrated() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    owner["boot_profile"] = if cfg!(target_arch = "aarch64") {
        "initramfs-tools-0.142ubuntu25.8-amd64-local-v1"
    } else {
        "initramfs-tools-0.142ubuntu25.8-arm64-local-v1"
    }
    .into();
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_err());
    assert!(!fixture.path(VAULT).exists());
}

#[test]
fn legitimate_inverse_phase_change_keeps_binding_but_boot_change_refuses() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    let hash = hash(&source).unwrap();
    fixture.provision(&source, &hash).unwrap();
    let original = fixture.owner_raw();
    for phase in ["uninstalling", "removed", "rolled_back"] {
        let mut owner: serde_json::Value = serde_json::from_slice(&original).unwrap();
        owner["phase"] = phase.into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
        assert!(checked(&fixture.root()).is_ok(), "{phase}");
    }
    let mut owner: serde_json::Value = serde_json::from_slice(&original).unwrap();
    owner["applied_boot_id"] = "aaaaaaaa-abcd-abcd-abcd-123456789abc".into();
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    assert!(checked(&fixture.root()).is_err());
}

#[test]
fn native_classic_helper_is_a_complete_owned_role_with_its_own_bound() {
    let fixture = Fixture::new();
    let path = crate::debian13::policy::PROGRAM;
    let bytes = vec![b'x'; (4 << 20) + 1];
    fixture.put(path, &bytes, 0o755);
    let mut owner: serde_json::Value = serde_json::from_slice(&fixture.owner_raw()).unwrap();
    owner["owned"][path] = digest(&bytes).into();
    let catalog = "/usr/lib/aegis/initrd-policy/aegis_initrd_classic_editions.json";
    let editions = include_bytes!("../../../../scripts/lib/aegis_initrd_classic_editions.json");
    fixture.put(catalog, editions, 0o755);
    owner["owned"][catalog] = digest(editions).into();
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    assert!(Owner::load(&fixture.root()).is_ok());
    assert_eq!(
        crate::profile::files(&owner).unwrap(),
        state::CLASSIC_NATIVE_FILES
    );
    fixture.put(catalog, b"changed", 0o755);
    assert!(Owner::load(&fixture.root()).is_err());
    fixture.put(catalog, editions, 0o755);
    let mut incomplete = owner.clone();
    incomplete["owned"].as_object_mut().unwrap().remove(catalog);
    fixture.put(
        state::MANIFEST,
        &serde_json::to_vec(&incomplete).unwrap(),
        0o600,
    );
    assert!(Owner::load(&fixture.root()).is_err());
    fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    fs::remove_file(fixture.path(path)).unwrap();
    assert!(Owner::load(&fixture.root()).is_err());
    fixture.put(path, b"changed", 0o755);
    assert!(Owner::load(&fixture.root()).is_err());
    fixture.put(path, &bytes, 0o644);
    assert!(Owner::load(&fixture.root()).is_err());
}
