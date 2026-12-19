//! The combined DEB manifest must repeat byte for byte on any builder.
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn build(output_dir: &Path) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
        .args(["build-deb-package-manifest", "--output-dir"])
        .arg(output_dir)
        .args(["--deb-name", "frivane_0.0.0_arm64.deb"])
        .args(["--version", "0.0.0", "--deb-arch", "arm64"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(output_dir.join("deb-package.manifest.json")).unwrap()
}

/// Absolute paths a manifest may name are paths inside the package.
fn builder_paths(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) if text.starts_with('/') && !text.starts_with("/usr/") => {
            found.push(text.clone());
        }
        Value::Array(items) => items.iter().for_each(|item| builder_paths(item, found)),
        Value::Object(map) => map.values().for_each(|item| builder_paths(item, found)),
        _ => {}
    }
}

#[test]
fn manifest_repeats_without_a_builder_path() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let bytes = build(first.path());
    assert_eq!(bytes, build(second.path()));

    let manifest: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(manifest["package_name"], "frivane");
    let mut found = Vec::new();
    builder_paths(&manifest, &mut found);
    assert_eq!(found, Vec::<String>::new());
    let text = String::from_utf8(bytes).unwrap();
    assert!(!text.contains(first.path().to_str().unwrap()));
}
