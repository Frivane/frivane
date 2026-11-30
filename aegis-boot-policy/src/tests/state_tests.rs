use super::{Fixture, GUARD};
use crate::{files::Root, state};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn armed_explicit_guard_and_np3_are_admitted_as_data() {
    let fixture = Fixture::new();
    assert!(state::snapshot(&fixture.root()).is_ok());
    // No running-client precondition is invented for an activation failure.
    assert!(!fixture
        .path("/var/lib/aegis-install/client/client.pid")
        .exists());
}

#[test]
fn every_auto_authority_refuses_with_a_valid_guard() {
    for path in state::AUTO_PATHS {
        let fixture = Fixture::new();
        fixture.put(path, b"authority");
        assert!(state::snapshot(&fixture.root()).is_err(), "{path}");
        assert_eq!(
            fs::read(fixture.path(state::GUARD)).unwrap(),
            GUARD.as_bytes()
        );
    }
}

#[test]
fn dangling_authority_and_each_pattern_refuse() {
    let fixture = Fixture::new();
    symlink("absent", fixture.path(state::AUTO_PATHS[3])).unwrap();
    assert!(state::snapshot(&fixture.root()).is_err());
    for name in [
        "auto-guardian-install-passive-abc.json",
        "auto-terminal-registration-pending-abc.json",
    ] {
        let fixture = Fixture::new();
        fixture.put(&format!("/var/lib/aegis-install/client/{name}"), b"pending");
        assert!(state::snapshot(&fixture.root()).is_err());
    }
}

#[test]
fn unknown_guard_type_and_each_link_form_refuse() {
    for kind in ["symlink", "dangling", "directory", "fifo", "hardlink"] {
        let fixture = Fixture::new();
        let path = fixture.path(state::GUARD);
        let saved = path.with_file_name("saved");
        fs::rename(&path, &saved).unwrap();
        match kind {
            "symlink" => symlink(&saved, &path).unwrap(),
            "dangling" => symlink("absent", &path).unwrap(),
            "directory" => fs::create_dir(&path).unwrap(),
            "hardlink" => fs::hard_link(&saved, &path).unwrap(),
            _ => {
                let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
        }
        assert!(state::snapshot(&fixture.root()).is_err(), "{kind}");
        assert_eq!(fs::read(saved).unwrap(), GUARD.as_bytes());
    }
}

#[test]
fn untrusted_mode_and_symlink_ancestor_refuse_even_for_absence() {
    let fixture = Fixture::new();
    let path = fixture.path(state::GUARD);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(state::snapshot(&fixture.root()).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let parent = path.parent().unwrap();
    let saved = parent.with_file_name("saved-client");
    fs::rename(parent, &saved).unwrap();
    symlink(&saved, parent).unwrap();
    assert!(state::snapshot(&fixture.root()).is_err());
    assert!(fixture
        .root()
        .absent("/var/lib/aegis-install/client/missing")
        .is_err());
}

#[test]
fn split_requires_exact_bytes_and_original_regular_leaf() {
    let fixture = Fixture::new();
    let path = format!("{}.auto-lease-split", state::GUARD);
    let marker = b"capture-recovery-in-progress-v1\n";
    fixture.put(&path, marker);
    assert!(state::snapshot(&fixture.root()).is_ok());
    for raw in [
        b"capture-recovery-in-progress-v1".as_slice(),
        b"capture-recovery-in-progress-v1\n\n",
        b"capture-recovery-in-progress-v1\nsuffix",
        b"",
    ] {
        fixture.put(&path, raw);
        assert!(state::snapshot(&fixture.root()).is_err());
    }
    fs::remove_file(fixture.path(&path)).unwrap();
    fixture.put("/var/lib/aegis-install/client/target", marker);
    symlink("target", fixture.path(&path)).unwrap();
    assert!(state::snapshot(&fixture.root()).is_err());
}

fn disarmed() -> Fixture {
    let fixture = Fixture::new();
    fixture.put(state::GUARD, GUARD.replace("armed=1", "armed=0").as_bytes());
    fixture.put(state::MANIFEST, br#"{"schema":"aegis_initrd_policy_owner_v1","boot_profile":"initramfs-tools-0.142ubuntu25.8-arm64-local-v1","phase":"removed"}"#);
    fixture
}

#[test]
fn disarmed_guard_requires_completed_classic_inverse() {
    let fixture = disarmed();
    assert!(state::snapshot(&fixture.root()).is_ok());
    for path in state::CLASSIC_FILES {
        let fixture = disarmed();
        fixture.put(path, b"still-owned");
        assert!(state::snapshot(&fixture.root()).is_err(), "{path}");
    }
    for raw in [b"{}".as_slice(), br#"{"schema":"aegis_initrd_policy_owner_v1","boot_profile":"unknown","phase":"removed"}"#,
        br#"{"schema":"aegis_initrd_policy_owner_v1","boot_profile":"initramfs-tools-0.142ubuntu25.8-arm64-local-v1","phase":"active"}"#,
        br#"{"schema":"aegis_initrd_policy_owner_v1","boot_profile":"initramfs-tools-0.142ubuntu25.8-arm64-local-v1","phase":"removed","phase":"removed"}"#] {
        fixture.put(state::MANIFEST, raw);
        assert!(state::snapshot(&fixture.root()).is_err());
    }
}

#[test]
fn missing_guard_never_mints_an_exception() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.path(state::GUARD)).unwrap();
    assert!(state::snapshot(&fixture.root()).is_err());
}

#[test]
fn disarmed_dracut_requires_all_policy_files_absent_and_completed_inverse() {
    for explicit in [false, true] {
        let fixture = disarmed();
        let mut owner =
            serde_json::json!({"schema":"aegis_initrd_policy_owner_v1","phase":"removed"});
        if explicit {
            owner["boot_profile"] = "dracut-110-deb-local-v1".into();
        }
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap());
        assert!(state::snapshot(&fixture.root()).is_ok());
        for path in crate::profile::DRACUT_FILES {
            fixture.put(path, b"remaining");
            assert!(state::snapshot(&fixture.root()).is_err(), "{path}");
            fs::remove_file(fixture.path(path)).unwrap();
        }
        owner["phase"] = "uninstalling".into();
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap());
        assert!(state::snapshot(&fixture.root()).is_err());
    }
}

#[test]
fn oversized_guard_and_world_writable_parent_refuse() {
    let fixture = Fixture::new();
    fixture.put(state::GUARD, &vec![b'a'; 16385]);
    assert!(state::snapshot(&fixture.root()).is_err());
    fixture.put(state::GUARD, GUARD.as_bytes());
    fs::set_permissions(
        fixture.path("/var/lib/aegis-install/client"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert!(state::snapshot(&fixture.root()).is_err());
}

#[test]
fn system_root_does_not_trust_a_user_fixture() {
    let fixture = Fixture::new();
    if unsafe { libc::geteuid() } != 0 {
        assert!(Root::system()
            .unwrap()
            .open(fixture.path(state::GUARD).to_str().unwrap())
            .is_err());
    }
}
