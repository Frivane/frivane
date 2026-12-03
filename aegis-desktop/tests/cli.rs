use std::{fs, process::Command};

#[test]
fn privileged_cli_rejects_extra_arguments_without_echoing_them() {
    for args in [vec!["connect", "DO-NOT-ECHO"], vec!["DO-NOT-ECHO"], vec![]] {
        let output = Command::new(env!("CARGO_BIN_EXE_aegis-desktop-helper"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("DO-NOT-ECHO"));
    }
}

#[test]
fn no_gui_invalid_action_exits_without_display_or_privilege_prompt() {
    let path = std::env::temp_dir().join(format!(
        "aegis-desktop-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-desktop"))
        .args(["--no-gui", "DO-NOT-ECHO"])
        .env("HOME", &path)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    fs::remove_dir_all(path).unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "unknown no-gui action"
    );
}
