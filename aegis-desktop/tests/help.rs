use std::process::Command;

#[test]
fn help_is_read_only_and_needs_no_display_or_installed_helper() {
    for args in [vec!["--help"], vec!["-h"], vec!["--no-gui", "--help"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_aegis-desktop"))
            .args(args)
            .env_remove("HOME")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(String::from_utf8(output.stdout).unwrap().contains("Usage:"));
    }
}

#[test]
fn version_is_read_only_and_needs_no_display_or_installed_helper() {
    for args in [vec!["--version"], vec!["-V"], vec!["--no-gui", "--version"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_aegis-desktop"))
            .args(args)
            .env_remove("HOME")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.starts_with(concat!(
                "aegis-desktop ",
                env!("CARGO_PKG_VERSION"),
                " (git "
            )),
            "{text}"
        );
    }
}
