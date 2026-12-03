//! Execute the real shell wrapper against inert fixture commands.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn function(name: &str) -> String {
    let source = include_str!("../../install.sh");
    let start = format!("{name}() {{\n");
    let body = source
        .split_once(&start)
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    format!("{start}{body}\n}}\n")
}

#[test]
fn installer_vm_notice_precedes_boot_refusal_and_failure_propagates() {
    let root = tempfile::tempdir().unwrap();
    let client = root.path().join("client");
    fs::write(&client, "#!/bin/sh\n[ \"$*\" = vm-assess ] || exit 99\necho vm-assess >> \"$CALLS\"\necho VM-scope-fixture >&2\nexit \"$VM_EXIT\"\n").unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
    let calls = root.path().join("calls");
    let program = format!("{}\ndevice_verify_initramfs() {{ echo boot >> \"$CALLS\"; return 78; }}\ndevice_assess_full_wide_host /public-fixture \"$CLIENT\"", function("device_assess_full_wide_host"));
    for (vm_exit, expected_calls, expected_exit) in
        [(0, "vm-assess\nboot\n", 78), (74, "vm-assess\n", 74)]
    {
        fs::write(&calls, "").unwrap();
        let output = Command::new("bash")
            .args(["-c", &program])
            .env("CLIENT", &client)
            .env("CALLS", &calls)
            .env("VM_EXIT", vm_exit.to_string())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected_exit));
        assert_eq!(fs::read_to_string(&calls).unwrap(), expected_calls);
        assert!(String::from_utf8_lossy(&output.stderr).contains("VM-scope-fixture"));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn auto_assessor_calls_rust_vm_assessment_and_stops_on_its_failure() {
    let root = tempfile::tempdir().unwrap();
    let client = root.path().join("client");
    fs::write(
        &client,
        "#!/bin/sh\n[ \"$*\" = vm-assess ] || exit 99\necho AUTO-VM-fixture >&2\nexit 74\n",
    )
    .unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
    let program = format!(
        "{}\ndevice_assess_guard_host unused full-wide-tun",
        function("device_assess_guard_host")
    );
    let output = Command::new("bash")
        .args(["-c", &program])
        .env("PREFLIGHT_CLIENT_BINARY", &client)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(74));
    assert!(String::from_utf8_lossy(&output.stderr).contains("AUTO-VM-fixture"));
    assert!(output.stdout.is_empty());
}
