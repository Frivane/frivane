//! Explicit credential disclosure never needs configuration, identity or a relay.
mod common;
use std::{fs, process::Command};

#[test]
fn explicit_command_reads_only_private_record_and_rejects_public_or_missing_file() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("socks-auth.json");
    aegis_core::secret_file::write_private_new(
        &path,
        br#"{"version":1,"username":"fixture-user","password":"fixture-private-password"}"#,
    )
    .unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_aegis-client"))
            .current_dir(root.path())
            .args(["socks-credentials", "--file"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let output = run();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "username: fixture-user\npassword: fixture-private-password\n"
    );
    assert!(output.stderr.is_empty());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let refused = run();
        assert!(!refused.status.success());
        assert!(!String::from_utf8_lossy(&refused.stderr).contains("fixture-private-password"));
        assert!(refused.stdout.is_empty());
    }
    fs::remove_file(&path).unwrap();
    assert!(!run().status.success());
    assert!(!path.exists());
}

#[test]
fn startup_probe_refuses_configuration_without_any_socks_credentials() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("no-auth.toml");
    common::write_private_file(&path, "mode='direct'\n[ingress]\nprimary='socks5'\nallow_fallback=false\n[socks]\nlisten='127.0.0.1:0'\n[direct]\npersist_state=false\nstrategies=['passthrough']\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-client"))
        .args(["--config"])
        .arg(&path)
        .args(["--ingress-startup-probe", "--json", "--no-runtime-events"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "startup probe must fail closed without auth"
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("SOCKS authentication required"),
        "must explain credential provisioning: {text}"
    );
    assert!(
        !path.with_file_name("socks-auth.json").exists(),
        "startup never silently provisions credentials"
    );
}
