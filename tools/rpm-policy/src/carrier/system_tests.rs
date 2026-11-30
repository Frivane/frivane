use super::{admits, inspect_helper, lock_line_matches, read_os_release, require_self, status};
use crate::carrier::machine::{transition, Outcome, PackageId, Request, Step};
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn only_almalinux_98_x86_64_is_admitted() {
    let text = "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nVERSION_ID=\"9.8\"\n";
    assert!(admits(text, "x86_64"));
    assert!(!admits(text, "aarch64"));
    assert!(!admits("ID=ubuntu\nVERSION_ID=\"24.04\"\n", "x86_64"));
    assert!(!admits("ID=almalinux\nVERSION_ID=9\n", "x86_64"));
    assert!(!admits(
        &format!("ID=almalinux\nVERSION_ID=9.8\n{}\n", "x".repeat(300)),
        "x86_64"
    ));
}

#[test]
fn os_release_follows_only_the_distribution_link() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("etc")).unwrap();
    fs::create_dir_all(root.path().join("usr/lib")).unwrap();
    fs::write(
        root.path().join("usr/lib/os-release"),
        "ID=almalinux\nVERSION_ID=9.8\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("../usr/lib/os-release", root.path().join("etc/os-release"))
        .unwrap();
    let text = read_os_release(&root.path().join("etc")).unwrap();
    assert!(admits(&text, "x86_64"));
    fs::remove_file(root.path().join("etc/os-release")).unwrap();
    std::os::unix::fs::symlink("/tmp/other-release", root.path().join("etc/os-release")).unwrap();
    assert!(read_os_release(&root.path().join("etc")).is_err());
    fs::remove_file(root.path().join("etc/os-release")).unwrap();
    fs::write(
        root.path().join("etc/os-release"),
        "ID=almalinux\nVERSION_ID=9.8\n",
    )
    .unwrap();
    assert!(admits(
        &read_os_release(&root.path().join("etc")).unwrap(),
        "x86_64"
    ));
}

#[test]
fn lock_lines_match_only_a_write_holder() {
    let line = "12: POSIX ADVISORY WRITE 100 08:02:99 0 EOF";
    assert!(lock_line_matches(line, (8, 2), 99));
    assert!(!lock_line_matches(line, (8, 2), 100));
    assert!(!lock_line_matches(
        "12: POSIX ADVISORY READ 100 08:02:99 0 EOF",
        (8, 2),
        99
    ));
}

#[test]
fn helper_symlink_and_other_executable_are_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("alma-carrier");
    fs::write(&path, b"helper").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let helper = inspect_helper(&path, uid, gid).unwrap();
    assert!(require_self(&helper).is_err());
    let link = root.path().join("linked");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(inspect_helper(&link, uid, gid).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(inspect_helper(&path, uid, gid).is_err());
}

#[test]
fn status_does_not_admit_full_mode() {
    let package = PackageId::new("aegis-client", 0, "0.3.50", "1.el9", "x86_64").unwrap();
    let request = Request {
        step: Step::Post,
        count: 1,
        package: &package,
        prior_deny: None,
        helper_sha256: "abababababababababababababababababababababababababababababababab",
        lock_held: true,
    };
    let Outcome::Store(record) = transition(None, &request).unwrap() else {
        panic!("missing record");
    };
    let text = status(&record);
    assert!(text.contains("\"full_mode_acceptance\":false"));
    assert!(text.contains("\"services_enabled\":false"));
    assert!(!text.contains("true"));
}
