use std::process::Command;

#[cfg(target_os = "linux")]
#[test]
fn linux_fork_wrapper_object_is_linked() {
    let ptr = aegis_client::flock_fork::__wrap_fork as *const ();
    assert!(!ptr.is_null());
}

fn client(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_aegis-client"))
        .args(["profile", "boot-policy-removal"])
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn version_is_exact_and_never_an_admission() {
    let output = client(&["version"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"aegis-boot-policy-removal-v1\n");
    let output = client(&["runtime-version"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"aegis-boot-policy-runtime-v1\n");
    let output = client(&["admit", "--channel-fd=-1"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn channel_is_required_and_arbitrary_commands_are_rejected() {
    for arguments in [
        &["admit"][..],
        &["release"][..],
        &["admit", "--root=/tmp"][..],
    ] {
        let output = client(arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn runtime_mutators_are_explicit_and_restore_cannot_choose_another_digest() {
    for action in [
        "provision-runtime",
        "restore-runtime",
        "exec-admission",
        "admit-bound",
        "recheck-held",
        "probe-runtime",
    ] {
        let output = client(&[action, "--help"]);
        assert!(output.status.success(), "{action}");
    }
    for arguments in [
        vec![
            "provision-runtime",
            "--source-fd=0",
            "--binary-sha256=bad",
            "--owner-sha256=bad",
        ],
        vec![
            "restore-runtime",
            "--source-fd=0",
            "--owner-sha256=bad",
            "--binary-sha256=bad",
        ],
        vec!["exec-admission", "--channel-fd=0", "--command=sh"],
        vec!["admit-bound"],
        vec!["probe-runtime", "--source-fd=3"],
        vec![
            "recheck-held",
            "--install-fd=3",
            "--guard-fd=4",
            "--initrd-fd=5",
            "--state-fd=6",
        ],
    ] {
        let output = client(&arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}
