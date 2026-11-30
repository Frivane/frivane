#[cfg(test)]
mod geneva_bridge_tests {
    use super::*;
    #[test]
    fn operator_manifest_and_file_sums_cover_optional_bridge_bytes() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "aegis-geneva-manifest-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        for (name, data) in [
            ("Cargo.lock", b"fixture-lock".as_slice()),
            ("bin/aegis-server", b"fixture-server"),
            ("bin/aegis-client", b"fixture-client"),
            ("bin/aegis-geneva-bridge", b"fixture-bridge-one"),
        ] {
            fs::write(root.join(name), data).unwrap();
        }
        build_release_bundle_manifest(
            &root,
            "0.3.50",
            "x86_64",
            "x86_64-unknown-linux-gnu",
            "fixture-source",
            "fixture-time",
        )
        .unwrap();
        let first = read_json(&root.join("bundle.manifest.json")).unwrap();
        let sha = sha256_of(&root.join("bin/aegis-geneva-bridge")).unwrap();
        assert_eq!(first["binaries"]["aegis-geneva-bridge"]["sha256"], sha);
        assert!(fs::read_to_string(root.join("SHA256SUMS"))
            .unwrap()
            .contains(&format!("{sha}  bin/aegis-geneva-bridge")));
        assert!(first["files"]
            .as_array()
            .unwrap()
            .contains(&json!("bin/aegis-geneva-bridge")));
        fs::remove_file(root.join("bundle.manifest.json")).unwrap();
        fs::remove_file(root.join("SHA256SUMS")).unwrap();
        fs::write(root.join("bin/aegis-geneva-bridge"), b"fixture-bridge-two").unwrap();
        build_release_bundle_manifest(
            &root,
            "0.3.50",
            "x86_64",
            "x86_64-unknown-linux-gnu",
            "fixture-source",
            "fixture-time",
        )
        .unwrap();
        let second = read_json(&root.join("bundle.manifest.json")).unwrap();
        assert_ne!(
            first["binaries"]["aegis-geneva-bridge"]["sha256"],
            second["binaries"]["aegis-geneva-bridge"]["sha256"]
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
