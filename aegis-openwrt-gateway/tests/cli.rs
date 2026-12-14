#[cfg(unix)]
#[test]
fn invalid_arguments_are_not_echoed() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-openwrt-gateway"))
        .args(["apply", "private-argument-fixture"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-argument-fixture"));
    assert!(output.stderr.is_empty());
}
#[cfg(not(target_os = "linux"))]
#[test]
fn non_openwrt_check_refuses_as_json() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-openwrt-gateway"))
        .args(["check", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(78));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "error");
}
