use aegis_rpm_policy::{lab_payload, payload};
use std::path::{Path, PathBuf};

fn repository() -> PathBuf {
    std::env::var_os("AEGIS_LAB_SOURCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

#[test]
fn standalone_lab_payload_covers_client_manifest_without_activation() {
    let temp = tempfile::tempdir().unwrap();
    let client = temp.path().join("inert-client");
    std::fs::write(&client, b"INERT BUILD FIXTURE; NEVER EXECUTED").unwrap();
    let destination = temp.path().join("payload");
    let files = lab_payload::stage(&repository(), &client, &destination).unwrap();
    assert_eq!(files.len(), 131);
    let catalog = "usr/local/lib/aegis/helpers/lib/aegis_initrd_classic_editions.json";
    assert_eq!(
        std::fs::read(destination.join(catalog)).unwrap(),
        std::fs::read(repository().join("scripts/lib/aegis_initrd_classic_editions.json")).unwrap()
    );
    for row in payload::entries(payload::MANIFEST).unwrap() {
        assert!(
            destination.join(row.destination).is_file(),
            "{}",
            row.destination
        );
    }
    assert!(files.iter().any(|p| p.ends_with("tomli-2.3.1.cdx.json")));
    let unit =
        std::fs::read_to_string(destination.join("usr/lib/systemd/system/aegis-client.service"))
            .unwrap();
    assert!(!unit.contains("__AEGIS_"));
    for variant in ["a", "b"] {
        let text = lab_payload::spec(
            &files,
            "0.3.50",
            variant,
            "x86_64",
            &destination,
            &"a".repeat(40),
            "MIT AND Apache-2.0",
        )
        .unwrap();
        assert!(text.contains(&format!("Release: 1.lab.{variant}.el9")));
        assert!(text.contains("transaction-probe"));
        assert!(!text.contains("systemctl"));
        assert!(!text.contains("%post"));
        assert_eq!(
            text.lines()
                .filter(|l| *l == "/usr/local/bin/aegis-client")
                .count(),
            1
        );
    }
    assert!(lab_payload::stage(&repository(), &client, &destination).is_err());
}

#[test]
fn lab_spec_refuses_shell_macros_paths_and_unreviewed_variants() {
    let good = vec!["/usr/local/bin/aegis-client".into()];
    let source = "a".repeat(40);
    for (files, version, variant, path, license) in [
        (good.clone(), "0.3.50\n%pre", "a", "/stage", "MIT"),
        (good.clone(), "0.3.50", "release", "/stage", "MIT"),
        (good.clone(), "0.3.50", "a", "/stage;id", "MIT"),
        (good.clone(), "0.3.50", "a", "/stage", "%{lua:print(1)}"),
        (vec!["/tmp/x\n%post".into()], "0.3.50", "a", "/stage", "MIT"),
        (vec!["/usr/../tmp/x".into()], "0.3.50", "a", "/stage", "MIT"),
    ] {
        assert!(lab_payload::spec(
            &files,
            version,
            variant,
            "x86_64",
            Path::new(path),
            &source,
            license
        )
        .is_err());
    }
}
