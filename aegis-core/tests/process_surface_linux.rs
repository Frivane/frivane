//! Run process-title mutations in a child, away from the test harness threads.
#![cfg(target_os = "linux")]

use std::{fs, os::unix::process::CommandExt, process::Command};

const CHILD: &str = "PROCESS_SURFACE_CHILD";

#[test]
fn process_surface_child() {
    let Ok(alias) = std::env::var(CHILD) else {
        return;
    };
    let before = fs::read("/proc/self/cmdline").unwrap();
    assert!(before.windows(5).any(|window| window == b"aegis"));
    aegis_core::apply_process_alias(&alias).unwrap();
    // libtest runs this function on its own thread; the client integration
    // tests separately assert that ordinary startup renames the process leader.
    assert_eq!(
        fs::read_to_string("/proc/thread-self/comm").unwrap().trim(),
        alias
    );
    let after = fs::read("/proc/self/cmdline").unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(&after[..alias.len()], alias.as_bytes());
    assert!(after[alias.len()..].iter().all(|byte| *byte == 0));
    // The title is cosmetic: executable identity must remain observable.
    assert_eq!(
        fs::read_link("/proc/self/exe").unwrap(),
        std::env::current_exe().unwrap()
    );
}

#[test]
fn neutral_title_replaces_comm_and_every_original_argument_without_root() {
    let status = Command::new(std::env::current_exe().unwrap())
        .arg0("/synthetic/aegis-vpn-proxy")
        .args(["--exact", "process_surface_child", "--nocapture"])
        .env(CHILD, "cacheagentd")
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn invalid_aliases_do_not_change_either_surface() {
    let comm = fs::read("/proc/thread-self/comm").unwrap();
    let cmdline = fs::read("/proc/self/cmdline").unwrap();
    for alias in [
        "AEGIS",
        "frivane-agent",
        "vpn-worker",
        "proxy",
        "has space",
        "line\nbreak",
        "a\0b",
        "é",
        "abcdefghijklmnop",
    ] {
        assert!(aegis_core::apply_process_alias(alias).is_err(), "{alias:?}");
        assert_eq!(fs::read("/proc/thread-self/comm").unwrap(), comm);
        assert_eq!(fs::read("/proc/self/cmdline").unwrap(), cmdline);
    }
}
