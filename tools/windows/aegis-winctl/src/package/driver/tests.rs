use super::*;

fn pe(machine: u8) -> Vec<u8> {
    let mut bytes = vec![0; 128];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
    bytes[64..68].copy_from_slice(b"PE\0\0");
    bytes[68..70].copy_from_slice(&[0x64, machine]);
    bytes
}

pub(in crate::package) fn packages(driver: &Path) {
    for (directory, machine) in [("ARM64", 0xaa), ("x64", 0x86)] {
        let directory = driver.join(directory);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("aegis-tun.sys"), pe(machine)).unwrap();
        fs::write(directory.join("aegis-tun.cat"), [0x30, 0x82]).unwrap();
        fs::write(
            directory.join("aegis-tun.inf"),
            include_bytes!("../../../../../../drivers/windows/aegis-tun/aegis-tun.inf"),
        )
        .unwrap();
    }
}

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let driver = temp.path().join("driver");
    packages(&driver);
    let exe = temp.path().join("source.exe");
    fs::write(&exe, pe(0x86)).unwrap();
    (temp, driver, exe)
}

fn kit(exe: &Path, driver: &Path, output: &Path) -> Result<Value, WinctlError> {
    build_with_driver(exe, exe, output, "a".repeat(40), Some(driver))
}

#[test]
fn the_driver_kit_pins_both_packages_and_verifies_again() {
    let (temp, driver, exe) = fixture();
    let output = temp.path().join("kit");
    let built = kit(&exe, &driver, &output).unwrap();
    assert_eq!(built["driver_included"], true);
    let pin = built["manifest_sha256"].as_str().unwrap();
    let (files, manifest) = verify_with_policy(&output, pin, None).unwrap();
    assert_eq!((manifest.schema, files.len()), (SCHEMA, 13));
    assert!(!manifest.signed_release);
    let readme = std::str::from_utf8(&files["README.txt"]).unwrap();
    assert!(readme.contains("a test-signed kernel driver."));
    assert!(!readme.contains("does not contain\na kernel driver"));
    for leaf in LEAVES {
        assert!(manifest.files.contains_key(leaf), "{leaf}");
        let original = fs::read(output.join(leaf)).unwrap();
        fs::write(output.join(leaf), b"changed").unwrap();
        assert!(verify(&output, pin).is_err(), "{leaf}");
        fs::remove_file(output.join(leaf)).unwrap();
        assert!(verify(&output, pin).is_err(), "{leaf}");
        fs::write(output.join(leaf), original).unwrap();
        verify(&output, pin).unwrap();
    }
}

#[test]
fn swapped_processors_unsigned_and_foreign_packages_are_refused() {
    for (file, bytes) in [
        ("ARM64/aegis-tun.sys", pe(0x86)),
        ("x64/aegis-tun.sys", pe(0xaa)),
        ("x64/aegis-tun.cat", Vec::new()),
        ("ARM64/aegis-tun.inf", b"[Version]".to_vec()),
    ] {
        let (temp, driver, exe) = fixture();
        fs::write(driver.join(file), bytes).unwrap();
        let output = temp.path().join("kit");
        assert!(kit(&exe, &driver, &output).is_err(), "{file}");
        assert!(!output.exists(), "{file}");
    }
}

#[test]
fn a_kit_without_the_driver_keeps_its_schema_and_file_set() {
    let (temp, _, exe) = fixture();
    let output = temp.path().join("kit");
    let built = build(&exe, &exe, &output, "a".repeat(40)).unwrap();
    let pin = built["manifest_sha256"].as_str().unwrap();
    let (files, manifest) = verify_with_policy(&output, pin, None).unwrap();
    assert_eq!((manifest.schema, files.len()), (KIT_SCHEMA_UNSIGNED, 7));
}
