use super::*;
use crate::admission_test_support::Fixture;
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
};

fn helper(root: &Path) -> (PathBuf, String) {
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let path = bin.join("helper with spaces");
    fs::write(&path, b"inert helper bytes").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
    let expected = token(&path.metadata().unwrap());
    (path, expected)
}

#[test]
fn f73_protected_fixture_pins_identity_and_detects_replacement() {
    let root = Fixture::new();
    let (path, expected) = helper(&root.0);
    let pinned =
        PinnedHelper::open_at(&path, &expected, unsafe { libc::geteuid() }, &root.0).unwrap();
    pinned.recheck().unwrap();
    fs::rename(&path, path.with_extension("old")).unwrap();
    fs::write(&path, b"inert helper bytes").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
    assert!(pinned.recheck().is_err());
}

#[test]
fn f73_writable_parent_leaf_hardlink_and_linked_ancestor_refuse() {
    let root = Fixture::new();
    let (path, expected) = helper(&root.0);
    let owner = unsafe { libc::geteuid() };
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(PinnedHelper::open_at(&path, &expected, owner, &root.0).is_err());
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let current = token(&path.metadata().unwrap());
    assert!(PinnedHelper::open_at(&path, &current, owner, &root.0).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
    fs::hard_link(&path, root.0.join("other")).unwrap();
    let current = token(&path.metadata().unwrap());
    assert!(PinnedHelper::open_at(&path, &current, owner, &root.0).is_err());
    fs::remove_file(root.0.join("other")).unwrap();
    symlink(path.parent().unwrap(), root.0.join("alias")).unwrap();
    assert!(PinnedHelper::open_at(
        &root.0.join("alias/helper with spaces"),
        &token(&path.metadata().unwrap()),
        owner,
        &root.0
    )
    .is_err());
}

#[test]
fn f73_image_comparison_rejects_distinct_admitted_files_with_identical_bytes() {
    let a_root = Fixture::new();
    let b_root = Fixture::new();
    let (a_path, a_token) = helper(&a_root.0);
    let (b_path, b_token) = helper(&b_root.0);
    let owner = unsafe { libc::geteuid() };
    let a = PinnedHelper::open_at(&a_path, &a_token, owner, &a_root.0).unwrap();
    let b = PinnedHelper::open_at(&b_path, &b_token, owner, &b_root.0).unwrap();
    a.recheck().unwrap();
    b.recheck().unwrap();
    assert_eq!(fs::read(a_path).unwrap(), fs::read(b_path).unwrap());
    a.verify_image(&a).unwrap();
    assert!(a.verify_image(&b).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn f73_rust_acl_guard_rejects_fresh_token_with_readonly_posix_mode() {
    let root = Fixture::new();
    let (path, _) = helper(&root.0);
    let status = std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone allow write"])
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o555);
    let current = token(&path.metadata().unwrap());
    let error = match PinnedHelper::open_at(&path, &current, unsafe { libc::geteuid() }, &root.0) {
        Ok(_) => panic!("extended ACL must be refused with a fresh identity token"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("extended ACL"));
}

#[test]
fn f73_missing_wrong_and_mutated_identity_refuse() {
    let root = Fixture::new();
    let (path, expected) = helper(&root.0);
    let owner = unsafe { libc::geteuid() };
    assert!(PinnedHelper::current().is_err()); // No production --helper-identity was granted to a test runner.
    assert!(PinnedHelper::open_at(&path, "0:0", owner, &root.0).is_err());
    assert!(PinnedHelper::open_at(&path, &expected, owner + 1, &root.0).is_err());
    let pinned = PinnedHelper::open_at(&path, &expected, owner, &root.0).unwrap();
    // A same-size rewrite of the same inode differs from the pinned identity only in
    // mtime/ctime. On macOS, the only platform that ships this helper, one rewrite must
    // already be visible. Elsewhere the module is built for tests only, and a kernel that
    // stamps inode times from a coarse clock (Linux: once per timer tick) can give an
    // immediate rewrite the times the identity already holds, so the rewrite is repeated
    // until the kernel reports a different identity token.
    let attempts = if cfg!(target_os = "macos") { 1 } else { 2500 };
    for attempt in 1..=attempts {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&path, b"changed code bytes").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
        if token(&path.metadata().unwrap()) != expected {
            break;
        }
        assert!(
            attempt < attempts,
            "the rewrite never changed the identity token"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(pinned.recheck().is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn f73_kernel_pid_path_must_match_the_admitted_image_not_a_claim() {
    let root = Fixture::new();
    let (path, expected) = helper(&root.0);
    let pinned =
        PinnedHelper::open_at(&path, &expected, unsafe { libc::geteuid() }, &root.0).unwrap();
    assert!(pinned.verify_pid(-1).is_err());
    // This real test process is not the admitted fixture image. No root
    // helper or utun is started; proc_pidpath is read-only kernel metadata.
    assert!(pinned.verify_pid(std::process::id() as i32).is_err());
}
