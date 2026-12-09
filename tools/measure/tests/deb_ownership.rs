#[test]
fn legacy_and_native_deb_ownership_contract() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let result = std::process::Command::new("python3")
        .args(["-I", "-B"])
        .arg(root.join("scripts/test-verify-deb-archive-ownership.py"))
        .env(
            "AEGIS_DEB_OWNERSHIP_BINARY",
            env!("CARGO_BIN_EXE_aegis-deb-ownership"),
        )
        .status()
        .expect("запуск эталонного корпуса QA");
    assert!(result.success(), "корпус проверки владельцев DEB не прошёл");
}
