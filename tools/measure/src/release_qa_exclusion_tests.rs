use super::*;

#[test]
fn qa_wire_release_inventory_rejects_target_and_renamed_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let named = dir.path().join("aegis-client-wire");
    std::fs::write(&named, b"fixture").unwrap();
    assert!(entry(&named).is_err());
    let renamed = dir.path().join("innocent-name");
    let mut data = vec![b'x'; 65530];
    data.extend_from_slice(b"\0AEGIS_QA_CLIENT_WIRE_ONLY_V1\0");
    std::fs::write(&renamed, data).unwrap();
    assert!(entry(&renamed).is_err(), "tag spanning read chunks");
    std::fs::write(&renamed, b"product fixture").unwrap();
    assert!(entry(&renamed).is_ok());
}

fn package_root(stage: &Path, output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    super::super::build_package_root_manifest(
        output,
        stage,
        "test",
        "x86_64",
        "x86_64-unknown-linux-gnu",
        "test-source",
        "test-time",
    )
}

fn clean_stage(root: &Path) -> std::path::PathBuf {
    let stage = root.join("rootfs");
    let bin = stage.join("usr/local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["aegis-server", "aegis-client", "aegis-debian13"] {
        std::fs::write(bin.join(name), b"unmarked product fixture").unwrap();
    }
    stage
}

#[test]
fn qa_wire_release_producers_accept_clean_composition_with_any_build_features() {
    let dir = tempfile::tempdir().unwrap();
    let stage = clean_stage(dir.path());
    // Must also succeed under cargo test --workspace --all-features. The
    // producer's feature set is not the composition of the shipped payload.
    package_root(&stage, dir.path()).unwrap();
    super::super::build_split_deb_manifest(dir.path(), "test", "amd64").unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir.path().join("package-root.manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        manifest["files"],
        serde_json::json!([
            "usr/local/bin/aegis-client",
            "usr/local/bin/aegis-debian13",
            "usr/local/bin/aegis-server"
        ])
    );
    assert_eq!(manifest["binaries"].as_object().unwrap().len(), 3);
    assert!(manifest["binaries"].get("aegis-debian13").is_some());
    let split =
        std::fs::read_to_string(dir.path().join("split-deb-packages.manifest.json")).unwrap();
    assert!(!split.contains("aegis-client-wire"));
}

#[test]
fn qa_wire_release_producer_refuses_named_and_renamed_payload_before_manifest() {
    for (name, bytes) in [
        ("aegis-client-wire", &b"unmarked fixture"[..]),
        (
            "renamed-observer",
            &b"fixture\0AEGIS_QA_CLIENT_WIRE_ONLY_V1\0"[..],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let stage = clean_stage(dir.path());
        std::fs::write(stage.join("usr/local/bin").join(name), bytes).unwrap();
        let error = package_root(&stage, dir.path()).unwrap_err();
        assert!(error.to_string().contains("QA wire"));
        assert!(!dir.path().join("package-root.manifest.json").exists());
        assert!(!dir.path().join("SHA256SUMS").exists());
    }
}

#[test]
fn package_root_names_the_debian13_program_and_refuses_a_rename() {
    let dir = tempfile::tempdir().unwrap();
    let stage = dir.path().join("rootfs");
    let bin = stage.join("usr/local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("aegis-server"), b"server").unwrap();
    std::fs::write(bin.join("aegis-client"), b"client").unwrap();
    assert!(package_root(&stage, dir.path()).is_err());
    std::fs::write(bin.join("aegis-renamed"), b"renamed").unwrap();
    assert!(package_root(&stage, dir.path()).is_err());
    assert!(!dir.path().join("package-root.manifest.json").exists());
    std::fs::write(bin.join("aegis-debian13"), b"helper").unwrap();
    package_root(&stage, dir.path()).unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir.path().join("package-root.manifest.json")).unwrap(),
    )
    .unwrap();
    let mut keys: Vec<_> = manifest["binaries"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "aegis-client".to_string(),
            "aegis-debian13".to_string(),
            "aegis-server".to_string()
        ]
    );
    assert!(manifest["binaries"].get("aegis-renamed").is_none());
    assert!(manifest["files"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("usr/local/bin/aegis-renamed")));
}

#[test]
fn release_bundle_records_debian13_and_not_a_fourth_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("bin")).unwrap();
    for (name, data) in [
        ("Cargo.lock", &b"lock"[..]),
        ("bin/aegis-server", b"server"),
        ("bin/aegis-client", b"client"),
        ("bin/aegis-debian13", b"helper"),
        ("bin/relay-host", b"extra"),
    ] {
        std::fs::write(root.join(name), data).unwrap();
    }
    super::super::build_release_bundle_manifest(
        root,
        "0.3.50",
        "x86_64",
        "x86_64-unknown-linux-gnu",
        "fixture-source",
        "fixture-time",
    )
    .unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("bundle.manifest.json")).unwrap()).unwrap();
    let helper = &manifest["binaries"]["aegis-debian13"];
    assert_eq!(helper["path"], "bin/aegis-debian13");
    assert_eq!(
        helper["sha256"],
        super::super::sha256_of(&root.join("bin/aegis-debian13")).unwrap()
    );
    assert!(manifest["binaries"].get("relay-host").is_none());
    assert!(manifest["files"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("bin/relay-host")));
}
