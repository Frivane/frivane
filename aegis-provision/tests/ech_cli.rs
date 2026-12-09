#![cfg(all(feature = "server-ech", unix))]
use std::path::Path;
use std::process::Command;

fn command(path: &Path, operation: &str, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_aegis-provision"))
        .args(["ech", operation, "--key-file"])
        .arg(path)
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn issue_show_and_rotate_return_a_profile_pin_and_preserve_private_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ech.json");
    let issued = command(&path, "issue", &["--public-name", "cover.test"]);
    assert!(issued.status.success());
    let shown = command(&path, "show", &[]);
    assert!(shown.status.success());
    assert_eq!(shown.stdout, issued.stdout);
    let profile: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert!(profile["ech_config_list"].as_str().unwrap().len() > 32);
    assert_eq!(profile.as_object().unwrap().len(), 1);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!command(&path, "issue", &["--public-name", "cover.test"])
        .status
        .success());
    let rotated = command(&path, "rotate", &["--overlap-secs", "3600"]);
    assert!(rotated.status.success());
    assert_ne!(rotated.stdout, shown.stdout);
    assert_eq!(command(&path, "show", &[]).stdout, rotated.stdout);
    assert!(!command(&path, "rotate", &["--overlap-secs", "3600"])
        .status
        .success());
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
