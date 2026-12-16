use super::*;

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let desktop = temp.path().join("desktop");
    fs::create_dir(&desktop).unwrap();
    let exe = temp.path().join("source.exe");
    let mut bytes = vec![0; 128];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
    bytes[64..70].copy_from_slice(b"PE\0\0\x64\x86");
    fs::write(&exe, &bytes).unwrap();
    fs::write(desktop.join("aegis-tray.exe"), bytes).unwrap();
    let (secret, public) = aegis_provision::generate_keypair().unwrap();
    fs::write(desktop.join("own-server.pub"), public).unwrap();
    for arch in ["x86_64", "aarch64"] {
        let package = aegis_provision::sign_package(
            b"synthetic server",
            b"synthetic installer",
            arch,
            "0.0.0",
            &secret,
        )
        .unwrap();
        fs::write(desktop.join(format!("own-server-{arch}.aegis")), package).unwrap();
    }
    (temp, desktop, exe)
}

fn build_kit(desktop: &Path, exe: &Path, output: &Path) -> String {
    build_kit_with(desktop, exe, None, output)
}

fn build_kit_with(desktop: &Path, exe: &Path, driver: Option<PathBuf>, output: &Path) -> String {
    let result = build(args(desktop, exe, driver, false, output)).unwrap();
    result["manifest_sha256"].as_str().unwrap().into()
}

fn args(
    desktop: &Path,
    exe: &Path,
    driver: Option<PathBuf>,
    gnu: bool,
    output: &Path,
) -> BuildArgs {
    BuildArgs {
        driver,
        wintun: None,
        gnu_runtime: gnu,
        client: exe.into(),
        winctl: exe.into(),
        desktop: desktop.into(),
        output: output.into(),
        source_commit: "a".repeat(40),
    }
}

fn repin(output: &Path, name: &str, bytes: &[u8]) -> String {
    fs::write(output.join(name), bytes).unwrap();
    let mut manifest: Manifest =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    manifest.files.insert(name.into(), hash(bytes));
    let raw = serde_json::to_vec(&manifest).unwrap();
    fs::write(output.join("manifest.json"), &raw).unwrap();
    hash(&raw)
}

#[test]
fn exact_desktop_set_installs_and_legacy_schema_stays_unchanged() {
    let (temp, desktop, exe) = fixture();
    let output = temp.path().join("kit");
    let pin = build_kit(&desktop, &exe, &output);
    let (files, manifest) = verify_with_policy(&output, &pin, None).unwrap();
    assert_eq!(manifest.schema, SCHEMA);
    assert!(!manifest.signed_release);
    assert_eq!(files.len(), 11);
    assert_eq!(
        crate::install_payload::plan(false, true, &files)
            .unwrap()
            .binary_names,
        INSTALLED_NAMES
    );
    let mut incomplete = files;
    incomplete.remove("own-server.pub");
    assert!(crate::install_payload::plan(false, true, &incomplete).is_err());
    let base = temp.path().join("base");
    let result = super::super::build(&exe, &exe, &base, "a".repeat(40)).unwrap();
    let (_, manifest) =
        verify_with_policy(&base, result["manifest_sha256"].as_str().unwrap(), None).unwrap();
    assert_eq!(manifest.schema, KIT_SCHEMA_UNSIGNED);
    assert!(!manifest.files.contains_key("aegis-tray.exe"));
}

#[test]
fn key_or_architecture_substitution_is_refused_even_with_a_new_manifest_pin() {
    for key in [false, true] {
        let (temp, desktop, exe) = fixture();
        let output = temp.path().join("kit");
        build_kit(&desktop, &exe, &output);
        let (name, bytes) = if key {
            ("own-server.pub", vec![7; 32])
        } else {
            (
                "own-server-aarch64.aegis",
                fs::read(output.join("own-server-x86_64.aegis")).unwrap(),
            )
        };
        let pin = repin(&output, name, &bytes);
        assert!(verify(&output, &pin).is_err());
    }
}

#[test]
fn tray_machine_and_extra_payload_are_refused() {
    let (temp, desktop, exe) = fixture();
    let output = temp.path().join("kit");
    let pin = build_kit(&desktop, &exe, &output);
    fs::write(output.join("extra.exe"), b"unexpected").unwrap();
    assert!(verify(&output, &pin).is_err());
    fs::remove_file(output.join("extra.exe")).unwrap();
    let mut wrong = fs::read(&exe).unwrap();
    wrong[68..70].copy_from_slice(&0xaa64u16.to_le_bytes());
    let pin = repin(&output, "aegis-tray.exe", &wrong);
    assert!(verify(&output, &pin).is_err());
}

#[test]
fn the_full_kit_carries_the_tray_and_the_driver_together() {
    let (temp, desktop, exe) = fixture();
    let packages = temp.path().join("driver");
    driver::tests::packages(&packages);
    let output = temp.path().join("kit");
    let pin = build_kit_with(&desktop, &exe, Some(packages), &output);
    let (files, manifest) = verify_with_policy(&output, &pin, None).unwrap();
    assert_eq!((manifest.schema, files.len()), (DRIVER_SCHEMA, 17));
    assert_eq!(
        crate::install_payload::plan(true, true, &files)
            .unwrap()
            .binary_names,
        INSTALLED_NAMES
    );
    let readme = std::str::from_utf8(&files["README.txt"]).unwrap();
    assert!(readme.contains("a test-signed kernel driver."));
    assert!(!readme.contains("No kernel driver is included."));
    // Neither half may be dropped under a manifest that still claims both.
    for name in ["aegis-tray.exe", driver::LEAVES[0]] {
        let original = fs::read(output.join(name)).unwrap();
        fs::remove_file(output.join(name)).unwrap();
        assert!(verify(&output, &pin).is_err(), "{name}");
        fs::write(output.join(name), original).unwrap();
    }
    verify(&output, &pin).unwrap();
    // A replaced driver is refused even when the manifest names its hash.
    let pin = repin(&output, "driver-x64-aegis-tun.cat", b"");
    assert!(verify(&output, &pin).is_err());
}

#[test]
fn a_desktop_kit_without_a_driver_says_so() {
    let (temp, desktop, exe) = fixture();
    let output = temp.path().join("kit");
    build_kit(&desktop, &exe, &output);
    let readme = fs::read_to_string(output.join("README.txt")).unwrap();
    assert!(readme.contains("No kernel driver is included."));
}

#[test]
fn gnu_notices_go_only_with_an_adapter_and_name_the_gnu_driver_schema() {
    let (temp, desktop, exe) = fixture();
    let refused = temp.path().join("refused");
    assert!(build(args(&desktop, &exe, None, true, &refused)).is_err());
    assert!(!refused.exists());
    let packages = temp.path().join("driver");
    driver::tests::packages(&packages);
    let output = temp.path().join("kit");
    let built = build(args(&desktop, &exe, Some(packages), true, &output)).unwrap();
    let pin = built["manifest_sha256"].as_str().unwrap();
    let (files, manifest) = verify_with_policy(&output, pin, None).unwrap();
    assert_eq!((manifest.schema, files.len()), (GNU_DRIVER_SCHEMA, 18));
    assert!(files.contains_key(GNU_RUNTIME_NOTICE.0));
    let plan = crate::install_payload::plan(true, true, &files).unwrap();
    assert_eq!(plan.binary_names, INSTALLED_NAMES);
    // The notice is part of the pinned set: dropping it breaks the kit.
    fs::remove_file(output.join(GNU_RUNTIME_NOTICE.0)).unwrap();
    assert!(verify(&output, pin).is_err());
}
