use super::*;
#[cfg(windows)]
#[test]
fn unprovisioned_adapter_v2_and_legacy_v1_cannot_start_signed_verification() {
    let raw = include_bytes!("../../../release/authenticode-policy.json");
    let policy: TrustedAuthenticodePolicy = serde_json::from_slice(raw).unwrap();
    assert_eq!(policy.schema, AUTHENTICODE_POLICY_SCHEMA);
    assert!(policy.authenticode_provider_sha256.is_none());
    assert!(policy.rfc3161_structural_verifier_sha256.is_none());
    assert!(policy.provider_attestation_verifier_sha256.is_none());
    let directory = tempfile::tempdir().unwrap();
    let trusted = directory.path().join("policy.json");
    fs::write(&trusted, raw).unwrap();
    let manifest = Authenticode {
        publisher_certificate_sha256: "1".repeat(64),
        timestamp: "rfc3161".into(),
        executables: vec!["aegis-client.exe".into(), "aegis-winctl.exe".into()],
    };
    assert!(verify_signed_authenticode(directory.path(), &manifest, &trusted).is_err());
    let mut complete: serde_json::Value = serde_json::from_slice(raw).unwrap();
    // The ten-field v2 policy also pinned wintun.dll; v1 is older still.
    for legacy in [
        "aegis_windows_authenticode_policy_v1",
        "aegis_windows_authenticode_policy_v2",
    ] {
        complete["schema"] = json!(legacy);
        complete["publisher_certificate_sha256"] = json!("1".repeat(64));
        fs::write(&trusted, serde_json::to_vec(&complete).unwrap()).unwrap();
        assert!(verify_signed_authenticode(directory.path(), &manifest, &trusted).is_err());
    }
    complete["schema"] = json!("aegis_windows_authenticode_policy_v1");
    complete["publisher_certificate_sha256"] = json!("1".repeat(64));
    // Nonexistent entries are intentional: the legacy-schema refusal must
    // occur before any adapter open or PowerShell command can be attempted.
    for name in [
        "rfc3161_structural_verifier",
        "provider_attestation_verifier",
    ] {
        complete[name] = json!(directory.path().join("absent.ps1"));
    }
    for name in [
        "authenticode_provider_sha256",
        "rfc3161_structural_verifier_sha256",
        "provider_attestation_verifier_sha256",
    ] {
        complete[name] = json!("1".repeat(64));
    }
    fs::write(&trusted, serde_json::to_vec(&complete).unwrap()).unwrap();
    assert!(verify_signed_authenticode(directory.path(), &manifest, &trusted).is_err());
    complete["unexpected"] = json!(null);
    assert!(serde_json::from_value::<TrustedAuthenticodePolicy>(complete.clone()).is_err());
    complete.as_object_mut().unwrap().remove("unexpected");
    complete["authenticode_provider_sha256"] = json!(1);
    assert!(serde_json::from_value::<TrustedAuthenticodePolicy>(complete).is_err());
    let duplicate = br#"{"schema":"aegis_windows_authenticode_policy_v3","schema":"aegis_windows_authenticode_policy_v3"}"#;
    assert!(serde_json::from_slice::<TrustedAuthenticodePolicy>(duplicate).is_err());
}
fn fixture() -> (tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("source.exe");
    let mut bytes = vec![0; 128];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
    bytes[64..70].copy_from_slice(b"PE\0\0\x64\x86");
    fs::write(&exe, bytes).unwrap();
    let output = dir.path().join("kit");
    let result = build(&exe, &exe, &output, "a".repeat(40)).unwrap();
    (
        dir,
        output,
        result["manifest_sha256"].as_str().unwrap().to_string(),
    )
}
#[test]
fn arm64_unsigned_kit_binds_both_executable_machines_and_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.exe");
    let winctl = dir.path().join("winctl.exe");
    let mut arm64 = vec![0; 128];
    arm64[..2].copy_from_slice(b"MZ");
    arm64[60..64].copy_from_slice(&64u32.to_le_bytes());
    arm64[64..70].copy_from_slice(b"PE\0\0\x64\xaa");
    fs::write(&client, &arm64).unwrap();
    fs::write(&winctl, &arm64).unwrap();
    let kit = dir.path().join("kit");
    let result = build(&client, &winctl, &kit, "a".repeat(40)).unwrap();
    let pin = result["manifest_sha256"].as_str().unwrap();
    let (_, manifest) = verify_with_policy(&kit, pin, None).unwrap();
    assert_eq!(manifest.platform, "windows-aarch64");
    assert!(!manifest.signed_release);

    let mut x64 = arm64.clone();
    x64[69] = 0x86;
    fs::write(&winctl, &x64).unwrap();
    assert!(build(&client, &winctl, &dir.path().join("mixed"), "a".repeat(40)).is_err());

    let path = kit.join("manifest.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["platform"] = json!("windows-x86_64");
    let raw = serde_json::to_vec(&value).unwrap();
    fs::write(&path, &raw).unwrap();
    assert!(verify(&kit, &hash(&raw)).is_err());
}
#[test]
fn project_license_builder_copies_exact_source_bytes_and_pins_inventory() {
    let (_dir, kit, pin) = fixture();
    let (files, manifest) = verify_with_policy(&kit, &pin, None).unwrap();
    assert!(manifest.project_licenses);
    for (name, expected) in PROJECT_LICENSE_FILES {
        assert_eq!(files[name], expected);
        assert_eq!(fs::read(kit.join(name)).unwrap(), expected);
        assert_eq!(manifest.files[name], hash(expected));
    }
    assert_eq!(manifest.files.len(), 7);
}

#[test]
fn project_license_inventory_refuses_missing_and_tampered_files() {
    for (name, _) in PROJECT_LICENSE_FILES {
        let (_dir, kit, pin) = fixture();
        let original = fs::read(kit.join(name)).unwrap();
        fs::remove_file(kit.join(name)).unwrap();
        assert!(verify(&kit, &pin).is_err(), "missing {name}");
        fs::write(kit.join(name), b"synthetic changed project license").unwrap();
        assert!(verify(&kit, &pin).is_err(), "tampered {name}");
        fs::write(kit.join(name), original).unwrap();
        verify(&kit, &pin).unwrap();
    }
}

#[test]
fn project_license_declaration_preserves_exact_legacy_inventory() {
    let (_dir, kit, _pin) = fixture();
    let path = kit.join("manifest.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["schema"] = json!(6);
    value.as_object_mut().unwrap().remove("project_licenses");
    for (name, _) in PROJECT_LICENSE_FILES {
        value["files"].as_object_mut().unwrap().remove(name);
        fs::remove_file(kit.join(name)).unwrap();
    }
    let raw = serde_json::to_vec(&value).unwrap();
    fs::write(&path, &raw).unwrap();
    let (_, manifest) = verify_with_policy(&kit, &hash(&raw), None).unwrap();
    assert!(!manifest.project_licenses);
    fs::write(kit.join("NOTICE"), b"unmanifested extra").unwrap();
    assert!(verify(&kit, &hash(&raw)).is_err());
    fs::remove_file(kit.join("NOTICE")).unwrap();
    value["project_licenses"] = json!(true);
    let raw = serde_json::to_vec(&value).unwrap();
    fs::write(path, &raw).unwrap();
    assert!(
        verify(&kit, &hash(&raw)).is_err(),
        "declared current kit cannot omit project licenses"
    );
}

#[test]
fn third_party_notices_are_required_by_new_kit_schemas() {
    let (_dir, kit, _pin) = fixture();
    let path = kit.join("manifest.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(value["schema"], json!(14));
    value["files"]
        .as_object_mut()
        .unwrap()
        .remove("THIRD-PARTY-NOTICES");
    fs::remove_file(kit.join("THIRD-PARTY-NOTICES")).unwrap();
    let raw = serde_json::to_vec(&value).unwrap();
    fs::write(&path, &raw).unwrap();
    assert!(
        verify(&kit, &hash(&raw)).is_err(),
        "new schema cannot omit notices even with a repinned manifest"
    );
    value["schema"] = json!(6);
    let raw = serde_json::to_vec(&value).unwrap();
    fs::write(&path, &raw).unwrap();
    let (files, _) = verify_with_policy(&kit, &hash(&raw), None).unwrap();
    assert!(!files.contains_key("THIRD-PARTY-NOTICES"));
    assert!(
        files.contains_key("NOTICE"),
        "old licensed schema keeps its three-file contract"
    );
}

#[test]
fn research_notice_input_requires_the_existing_targeted_notice_producer() {
    let (dir, _, _) = fixture();
    let source = dir.path().join("source.exe");
    let research = dir.path().join("research-input");
    fs::create_dir(&research).unwrap();
    let output = dir.path().join("research-kit");
    assert!(build_with_research(
        &source,
        &source,
        &output,
        "a".repeat(40),
        Some(&research),
        None
    )
    .is_err());
    let notice = dir.path().join("research-notice.txt");
    fs::write(&notice, b"not a targeted research notice").unwrap();
    assert!(build_with_research(
        &source,
        &source,
        &output,
        "a".repeat(40),
        Some(&research),
        Some(&notice)
    )
    .is_err());
    assert!(!output.exists());
}

#[test]
fn exact_kit_rejects_extra_credentials_and_tampering() {
    let (_dir, kit, pin) = fixture();
    verify(&kit, &pin).unwrap();
    fs::write(kit.join("access.toml"), b"synthetic").unwrap();
    assert!(verify(&kit, &pin).is_err());
    fs::remove_file(kit.join("access.toml")).unwrap();
    fs::write(kit.join("aegis-client.exe"), b"tamper").unwrap();
    assert!(verify(&kit, &pin).is_err());
}
#[test]
fn wrong_independent_pin_rejected() {
    let (_dir, kit, _pin) = fixture();
    assert!(verify(&kit, &"b".repeat(64)).is_err());
}
#[test]
fn path_traversal_manifest_rejected_even_with_matching_pin() {
    let (_dir, kit, _pin) = fixture();
    let path = kit.join("manifest.json");
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let value = manifest.files.remove("aegis-client.exe").unwrap();
    manifest.files.insert("../aegis-client.exe".into(), value);
    let raw = serde_json::to_vec(&manifest).unwrap();
    fs::write(path, &raw).unwrap();
    assert!(verify(&kit, &hash(&raw)).is_err());
}
#[test]
fn signed_release_claim_needs_real_platform_signatures() {
    let (_dir, kit, _pin) = fixture();
    let path = kit.join("manifest.json");
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest.schema = KIT_SCHEMA_SIGNED;
    manifest.signed_release = true;
    manifest.authenticode = Some(Authenticode {
        publisher_certificate_sha256: "a".repeat(64),
        timestamp: "rfc3161".into(),
        executables: vec!["aegis-client.exe".into(), "aegis-winctl.exe".into()],
    });
    let raw = serde_json::to_vec(&manifest).unwrap();
    fs::write(path, &raw).unwrap();
    // Synthetic PE headers and a made-up pin can never promote a candidate.
    assert!(verify(&kit, &hash(&raw)).is_err());
}
#[test]
fn unsigned_candidate_cannot_use_signed_schema() {
    let (_dir, kit, _pin) = fixture();
    let path = kit.join("manifest.json");
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest.schema = KIT_SCHEMA_SIGNED;
    let raw = serde_json::to_vec(&manifest).unwrap();
    fs::write(path, &raw).unwrap();
    assert!(verify(&kit, &hash(&raw)).is_err());
}
#[test]
fn wintun_era_schema_numbers_are_refused_even_without_wintun_files() {
    let (_dir, kit, pin) = fixture();
    let path = kit.join("manifest.json");
    assert!(verify(&kit, &pin).is_ok());
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(manifest.schema, KIT_SCHEMA_UNSIGNED);
    for legacy in 2..=5 {
        manifest.schema = legacy;
        let raw = serde_json::to_vec(&manifest).unwrap();
        fs::write(&path, &raw).unwrap();
        assert!(verify(&kit, &hash(&raw)).is_err(), "schema {legacy}");
    }
}
