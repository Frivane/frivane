use super::authority::Check;
use super::owner::{Backup, Image, Owner, Pending, Record};
use super::recovery::{image_step, unlink_step, ImageStep, UnlinkStep};
use super::store::{Stamp, Store};
use super::*;
use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const KERNEL: &str = "6.12.117+deb13-cloud-amd64";
fn record(inode: u64, byte: char) -> Record {
    Record {
        stamp: Stamp { device: 1, inode },
        sha256: byte.to_string().repeat(64),
        mode: 0o644,
    }
}
fn owner() -> Owner {
    let mut before = std::collections::BTreeMap::new();
    for key in [
        "kernel inventory".to_owned(),
        "grub.d inventory".into(),
        "/etc/default/grub".into(),
        "/boot/grub/grub.cfg".into(),
        "/etc/fstab".into(),
        "/etc/crypttab".into(),
        format!("/boot/vmlinuz-{KERNEL}"),
        format!("/boot/initrd.img-{KERNEL}"),
    ] {
        before.insert(key, "a".repeat(64));
    }
    Owner::create(b"test program", KERNEL, before).unwrap()
}
fn image_owner() -> Owner {
    let mut result = owner();
    result.backups.insert(
        KERNEL.into(),
        Backup {
            path: super::owner::backup_path(KERNEL).unwrap(),
            sha256: "a".repeat(64),
        },
    );
    result.images.insert(
        KERNEL.into(),
        Image {
            nonce: "b".repeat(64),
            sha256: "c".repeat(64),
            original_sha256: "a".repeat(64),
            archive_projection_sha256: "c".repeat(64),
        },
    );
    result
}
fn file(path: &Path, body: &[u8], mode: u32) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}
struct Fault {
    calls: Cell<usize>,
    at: usize,
}
impl Check for Fault {
    fn check(&self, _: &crate::files::Root) -> Result<()> {
        let call = self.calls.get() + 1;
        self.calls.set(call);
        need(call != self.at, "test_interrupted")
    }
}
fn fixture() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store {
        root: crate::files::Root::fixture(dir.path()),
    };
    (dir, store)
}
#[test]
fn only_our_four_image_interruption_states_are_recoverable() {
    let (old, new, foreign) = (record(1, 'a'), record(2, 'b'), record(3, 'c'));
    assert_eq!(
        image_step(Some(&old), Some(&new), &old, &new).unwrap(),
        ImageStep::Exchange
    );
    assert_eq!(
        image_step(Some(&new), Some(&old), &old, &new).unwrap(),
        ImageStep::RemoveOld
    );
    assert_eq!(
        image_step(Some(&new), None, &old, &new).unwrap(),
        ImageStep::Complete
    );
    assert_eq!(
        image_step(Some(&old), None, &old, &new).unwrap(),
        ImageStep::Rebuild
    );
    for current in [None, Some(&old), Some(&new), Some(&foreign)] {
        for temporary in [None, Some(&old), Some(&new), Some(&foreign)] {
            let valid = matches!((current,temporary),(Some(a),Some(b)) if a==&old && b==&new || a==&new && b==&old)
                || matches!((current,temporary),(Some(a),None) if a==&old || a==&new);
            assert_eq!(image_step(current, temporary, &old, &new).is_ok(), valid);
        }
    }
    let cloned_bytes = Record {
        stamp: foreign.stamp,
        ..old.clone()
    };
    assert!(image_step(Some(&cloned_bytes), Some(&new), &old, &new).is_err());
}
#[test]
fn deletion_recovery_requires_the_recorded_inode_and_never_sweeps_a_name() {
    let (old, foreign) = (record(1, 'a'), record(2, 'a'));
    assert_eq!(
        unlink_step(Some(&old), None, &old).unwrap(),
        UnlinkStep::Quarantine
    );
    assert_eq!(
        unlink_step(None, Some(&old), &old).unwrap(),
        UnlinkStep::Remove
    );
    assert_eq!(unlink_step(None, None, &old).unwrap(), UnlinkStep::Complete);
    for pair in [
        (Some(&foreign), None),
        (None, Some(&foreign)),
        (Some(&old), Some(&old)),
        (Some(&old), Some(&foreign)),
    ] {
        assert!(unlink_step(pair.0, pair.1, &old).is_err());
    }
}
#[test]
fn owner_rejects_forged_role_sets_backup_paths_and_pending_names() {
    let good = image_owner();
    good.validate().unwrap();
    let mut changed = good.clone();
    changed.owned.insert("/foreign".into(), "a".repeat(64));
    assert!(changed.validate().is_err());
    let mut changed = good.clone();
    changed
        .owned
        .values_mut()
        .next()
        .unwrap()
        .replace_range(..1, "f");
    assert!(changed.validate().is_err());
    let mut changed = good.clone();
    changed.backups.get_mut(KERNEL).unwrap().path = "/foreign".into();
    assert!(changed.validate().is_err());
    let mut changed = good.clone();
    changed
        .before
        .insert("/root/foreign".into(), "a".repeat(64));
    assert!(changed.validate().is_err());
    let mut changed = good.clone();
    changed.before.remove("/etc/fstab");
    assert!(changed.validate().is_err());
    for temporary in [
        "/boot/.aegis-d13-image-foreign".to_owned(),
        format!("/boot/.aegis-d13-image-../{}", "a".repeat(64)),
    ] {
        let mut changed = good.clone();
        changed.pending = Some(Pending::Image {
            kernel: KERNEL.into(),
            temporary,
            old: record(1, 'a'),
            new: record(2, 'c'),
        });
        assert!(changed.validate().is_err());
    }
    let mut changed = good.clone();
    changed.pending = Some(Pending::Unlink {
        path: "/foreign".into(),
        temporary: format!("/.d13-unlink-{}", "a".repeat(64)),
        old: record(1, 'a'),
    });
    assert!(changed.validate().is_err());
}
#[test]
fn shared_strict_owner_json_refuses_duplicate_keys_at_every_level() {
    let raw = serde_json::to_string(&owner()).unwrap();
    Owner::parse(raw.as_bytes()).unwrap();
    let duplicate = raw.replacen('{', "{\"schema\":\"aegis_initrd_policy_owner_v1\",", 1);
    assert!(Owner::parse(duplicate.as_bytes()).is_err());
    let duplicate = raw.replace("\"detector\":{", "\"detector\":{\"class\":\"untrusted\",");
    assert!(Owner::parse(duplicate.as_bytes()).is_err());
}
#[test]
fn every_anonymous_publication_boundary_keeps_complete_old_or_new_bytes() {
    for at in 1..=25 {
        let (dir, store) = fixture();
        let path = dir.path().join("image");
        file(&path, b"old complete image", 0o644);
        let fault = Fault {
            calls: Cell::new(0),
            at,
        };
        let hash = crate::debian13::sources::digest(b"old complete image");
        let _ = store.atomic("/image", b"new complete image", 0o644, Some(&hash), &fault);
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            bytes == b"old complete image" || bytes == b"new complete image",
            "boundary {at}"
        );
        store
            .atomic(
                "/image",
                b"new complete image",
                0o644,
                Some(&hash),
                &Fault {
                    calls: Cell::new(0),
                    at: usize::MAX,
                },
            )
            .unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"new complete image");
    }
}
struct Swap {
    path: std::path::PathBuf,
    moved: std::path::PathBuf,
    called: Cell<bool>,
}
impl Check for Swap {
    fn check(&self, _: &crate::files::Root) -> Result<()> {
        if !self.called.replace(true) {
            std::fs::rename(&self.path, &self.moved).unwrap();
            file(&self.path, b"foreign body", 0o644);
        }
        Ok(())
    }
}
#[test]
fn replacement_during_admission_is_preserved_instead_of_unlinked() {
    let (dir, store) = fixture();
    let path = dir.path().join("owned");
    file(&path, b"source owned", 0o644);
    let proof = store.read("/owned", 1024, Some(0o644)).unwrap();
    let moved = dir.path().join("saved");
    let swap = Swap {
        path: path.clone(),
        moved: moved.clone(),
        called: Cell::new(false),
    };
    assert!(store
        .remove("/owned", proof.stamp, &proof.hash, proof.mode, &swap)
        .is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"foreign body");
    assert_eq!(std::fs::read(moved).unwrap(), b"source owned");
}
#[test]
fn foreign_or_nonempty_directories_and_foreign_payloads_refuse_before_deletion() {
    let (dir, store) = fixture();
    let sub = dir.path().join("policy");
    std::fs::create_dir(&sub).unwrap();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    file(&sub.join("foreign"), b"foreign", 0o644);
    let check = Fault {
        calls: Cell::new(0),
        at: usize::MAX,
    };
    assert!(store.rmdir("/policy", &check).is_err());
    assert_eq!(std::fs::read(sub.join("foreign")).unwrap(), b"foreign");
    assert!(store
        .atomic("/policy/foreign", b"our bytes", 0o644, None, &check)
        .is_err());
}
#[test]
fn native_argument_protocol_has_no_root_fact_file_or_readonly_lease_channel() {
    use super::cli::Options;
    let cases = [
        vec!["apply", "--root", "/foreign"],
        vec!["detect", "--held-fds", "3,4,5,6"],
        vec!["verify", "--boot", "yes"],
        vec!["verify", "--boot", "true", "--boot", "true"],
        vec!["preflight"],
        vec!["verify", "--facts", "/foreign"],
        vec!["unknown"],
    ];
    for case in cases {
        assert!(Options::parse(&case.into_iter().map(str::to_owned).collect::<Vec<_>>()).is_err());
    }
    assert!(Options::parse(&[
        "verify".into(),
        "--boot".into(),
        "true".into(),
        "--program".into(),
        "/fixed-program".into()
    ])
    .is_ok());
}

#[test]
fn owner_on_the_mounted_real_root_is_installed() {
    fn chain(root: &Path, relative: &str) -> std::path::PathBuf {
        let mut cursor = root.to_path_buf();
        for part in relative.split('/') {
            cursor.push(part);
            std::fs::create_dir(&cursor).unwrap();
            std::fs::set_permissions(&cursor, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        cursor
    }
    let dir = tempfile::tempdir().unwrap();
    let root = crate::files::Root::fixture(dir.path());
    assert!(!super::boot::owner_installed(&root).unwrap());
    let real = chain(dir.path(), "root/var/lib/aegis-install/boot-backup");
    file(&real.join("manifest.json"), b"{}", 0o600);
    assert!(super::boot::owner_installed(&root).unwrap());
    std::fs::remove_dir_all(dir.path().join("root")).unwrap();
    let switched = chain(dir.path(), "var/lib/aegis-install/boot-backup");
    file(&switched.join("manifest.json"), b"{}", 0o600);
    assert!(super::boot::owner_installed(&root).unwrap());
    std::fs::remove_dir_all(dir.path().join("var")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    chain(outside.path(), "var/lib/aegis-install/boot-backup");
    file(
        &outside
            .path()
            .join("var/lib/aegis-install/boot-backup/manifest.json"),
        b"{}",
        0o600,
    );
    std::os::unix::fs::symlink(outside.path(), dir.path().join("root")).unwrap();
    assert!(super::boot::owner_installed(&root).is_err());
}

fn owned_files() -> std::collections::BTreeMap<String, Vec<u8>> {
    super::owned::payloads(b"test program")
        .unwrap()
        .into_iter()
        .map(|(path, (bytes, _))| (path, bytes))
        .collect()
}

fn admit(
    owner: &Owner,
    nonce: &str,
    program: &str,
    files: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<super::boot::BootContinuation> {
    super::boot::continuation(owner, nonce, program, KERNEL, |path| {
        Ok(files.get(path).cloned())
    })
}

fn unlink_pending() -> Pending {
    Pending::Unlink {
        path: super::owned::PROGRAM.into(),
        temporary: format!(
            "/usr/lib/aegis/initrd-policy/.d13-unlink-{}",
            "d".repeat(64)
        ),
        old: record(4, 'e'),
    }
}

#[test]
fn unfinished_own_phase_resumes_without_a_marker_and_settled_phases_publish() {
    let files = owned_files();
    let nonce = "b".repeat(64);
    let mut owner = image_owner();
    let program = owner.program_sha256.clone();
    for phase in ["building", "rolling_back", "uninstalling"] {
        owner.phase = phase.into();
        owner.pending = None;
        assert_eq!(
            admit(&owner, &nonce, &program, &files).unwrap(),
            super::boot::BootContinuation::Resume,
            "{phase}"
        );
        assert!(!super::boot::publishes_boot_marker(phase, false));
    }
    // Exchange already happened; the phase is still building and recovery
    // has not cleared the pending record yet.
    owner.phase = "building".into();
    owner.pending = Some(unlink_pending());
    assert_eq!(
        admit(&owner, &nonce, &program, &files).unwrap(),
        super::boot::BootContinuation::Resume
    );
    owner.pending = None;
    for phase in ["awaiting_reboot", "active"] {
        owner.phase = phase.into();
        assert_eq!(
            admit(&owner, &nonce, &program, &files).unwrap(),
            super::boot::BootContinuation::Publish,
            "{phase}"
        );
        assert!(super::boot::publishes_boot_marker(phase, false));
        assert!(!super::boot::publishes_boot_marker(phase, true));
    }
    for phase in ["removed", "rolled_back"] {
        owner.phase = phase.into();
        assert_eq!(
            admit(&owner, &nonce, &program, &files).unwrap_err().code,
            "policy_boot_identity",
            "{phase}"
        );
    }
    owner.phase = "awaiting_reboot".into();
    owner.pending = Some(unlink_pending());
    assert_eq!(
        admit(&owner, &nonce, &program, &files).unwrap_err().code,
        "policy_boot_identity"
    );
}

#[test]
fn boot_continuation_holds_on_image_owner_and_file_substitution() {
    let mut files = owned_files();
    let nonce = "b".repeat(64);
    let mut owner = image_owner();
    let program = owner.program_sha256.clone();
    owner.phase = "awaiting_reboot".into();
    assert_eq!(
        admit(&owner, &"c".repeat(64), &program, &files)
            .unwrap_err()
            .code,
        "policy_boot_identity"
    );
    assert_eq!(
        admit(&owner, &nonce, &"e".repeat(64), &files)
            .unwrap_err()
            .code,
        "policy_boot_identity"
    );
    let mut foreign = owner.clone();
    foreign.kernel = "other-kernel".into();
    assert_eq!(
        admit(&foreign, &nonce, &program, &files).unwrap_err().code,
        "policy_boot_identity"
    );
    let path = files.keys().next().unwrap().clone();
    files.get_mut(&path).unwrap().push(0x7f);
    assert_eq!(
        admit(&owner, &nonce, &program, &files).unwrap_err().code,
        "policy_owned_changed"
    );
    files.remove(&path);
    assert_eq!(
        admit(&owner, &nonce, &program, &files).unwrap_err().code,
        "policy_owned_changed"
    );
    owner.phase = "building".into();
    assert_eq!(
        admit(&owner, &nonce, &program, &files).unwrap_err().code,
        "policy_owned_changed"
    );
    for phase in ["rolling_back", "uninstalling"] {
        owner.phase = phase.into();
        assert_eq!(
            admit(&owner, &nonce, &program, &files).unwrap(),
            super::boot::BootContinuation::Resume,
            "{phase}"
        );
    }
    files.insert(path, b"substituted".to_vec());
    assert_eq!(
        admit(&owner, &nonce, &program, &files).unwrap_err().code,
        "policy_owned_changed"
    );
}

#[test]
fn classic_preparation_does_not_pretend_to_be_a_kernel_change() {
    for action in ["prepare-classic", "restore-classic"] {
        let refused = super::cli::preparation_error(action);
        assert_eq!(refused.code, "policy_classic_preparation_unsupported");
        assert!(!refused.message.contains("ядра"));
        assert!(refused.message.contains(action));
        assert!(refused.message.contains("apply"));
    }
    let cloud = super::cli::preparation_error("prepare-cloud");
    assert_eq!(cloud.code, "policy_cloud_preparation_forbidden");
    assert!(cloud.message.contains("cloud-init"));
    let kernel = super::cli::preparation_error("kernel-hook");
    assert_eq!(kernel.code, "policy_explicit_inverse_required");
    assert!(kernel.message.contains("ядра"));
}

#[test]
fn closed_inverse_does_not_pin_the_helper() {
    for phase in ["removed", "rolled_back"] {
        assert!(!super::engine::pins_installed_program(phase));
    }
    for phase in [
        "building",
        "awaiting_reboot",
        "active",
        "rolling_back",
        "uninstalling",
    ] {
        assert!(super::engine::pins_installed_program(phase));
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn shared_fixture() -> (
    serde_json::Value,
    std::collections::BTreeMap<String, (Vec<u8>, u32)>,
) {
    let mut owner = image_owner();
    owner.phase = "awaiting_reboot".into();
    (
        serde_json::to_value(owner).unwrap(),
        super::owned::payloads(b"test program").unwrap(),
    )
}

/// A kill after the quarantine rename leaves the recorded name in our directory.
#[test]
fn a_repeated_inverse_first_finishes_its_own_recorded_quarantine() {
    let directory = "/usr/lib/aegis/initrd-policy";
    let path = super::owned::PATHS[0];
    let temporary = format!("{directory}/.d13-unlink-{}", "d".repeat(64));
    let (dir, store) = fixture();
    let at = |path: &str| dir.path().join(&path[1..]);
    for made in [directory, super::owner::BACKUP] {
        std::fs::create_dir_all(at(made)).unwrap();
    }
    std::fs::set_permissions(
        at(super::owner::BACKUP),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let body = &super::owned::metadata(&owner().program_sha256).unwrap()[path].0;
    let settle = |stage: &str| {
        let mut owner = image_owner();
        owner.phase = "uninstalling".into();
        let name = if stage == "quarantined" {
            &temporary
        } else {
            path
        };
        file(&at(name), body, 0o755);
        owner.pending = Some(Pending::Unlink {
            path: path.into(),
            temporary: temporary.clone(),
            old: Record::of(&store.read(name, 32 << 20, Some(0o755)).unwrap()),
        });
        if stage == "unlinked" {
            std::fs::remove_file(at(name)).unwrap();
        }
        let fault = Fault {
            calls: Cell::new(0),
            at: 0,
        };
        let result = super::engine::settle(&store, &mut owner, &fault);
        (result, owner)
    };
    for stage in ["named", "quarantined", "unlinked"] {
        let (result, owner) = settle(stage);
        result.unwrap();
        assert!(owner.pending.is_none(), "{stage}");
        assert!(store.absent(path).unwrap() && store.absent(&temporary).unwrap());
    }
    // Another name or another inode under the recorded name is still foreign.
    let mut owner = image_owner();
    owner.phase = "uninstalling".into();
    file(&at(&temporary), body, 0o755);
    assert_eq!(
        super::engine::settle(
            &store,
            &mut owner,
            &Fault {
                calls: Cell::new(0),
                at: 0
            }
        )
        .unwrap_err()
        .code,
        "policy_foreign_file"
    );
    let mut old = Record::of(&store.read(&temporary, 32 << 20, Some(0o755)).unwrap());
    old.stamp.inode += 1;
    owner.pending = Some(Pending::Unlink {
        path: path.into(),
        temporary: temporary.clone(),
        old,
    });
    assert!(super::engine::settle(
        &store,
        &mut owner,
        &Fault {
            calls: Cell::new(0),
            at: 0
        }
    )
    .is_err());
    assert!(!store.absent(&temporary).unwrap());
}

/// After an upgrade only this copy can finish an inverse of the older program.
#[test]
fn the_exact_program_is_kept_until_the_inverse_is_complete() {
    let (dir, store) = fixture();
    let backup = dir.path().join(&super::owner::BACKUP[1..]);
    std::fs::create_dir_all(&backup).unwrap();
    let calm = || Fault {
        calls: Cell::new(0),
        at: 0,
    };
    let kept = || store.read(super::owned::RETAINED, 64, Some(0o755));
    super::engine::discard(&store, &calm()).unwrap();
    for body in [&b"older program"[..], b"older program", b"newer program"] {
        super::engine::retain(&store, body, &calm()).unwrap();
        assert_eq!(kept().unwrap().bytes, body);
    }
    // A kill never leaves a torn copy under the name that is executed.
    let mut interrupted = 0;
    for call in 1..64 {
        let fault = Fault {
            calls: Cell::new(0),
            at: call,
        };
        let done = super::engine::retain(&store, b"third", &fault).is_ok();
        let bytes = kept().unwrap().bytes;
        assert!(bytes == b"newer program" || bytes == b"third");
        interrupted += usize::from(!done);
        super::engine::retain(&store, b"newer program", &calm()).unwrap();
    }
    assert!(interrupted > 2);
    super::engine::discard(&store, &calm()).unwrap();
    assert!(store.absent(super::owned::RETAINED).unwrap());
    // A foreign mode is not our copy.
    file(&backup.join("aegis-debian13"), b"foreign", 0o644);
    assert!(super::engine::retain(&store, b"third", &calm()).is_err());
    assert!(super::engine::discard(&store, &calm()).is_err());
}

/// Boot reads the whole hook directory, also after a kill in the quarantine.
#[test]
fn a_boot_accepts_only_the_recorded_quarantine_of_an_unfinished_inverse() {
    use crate::debian13::host::Host;
    let dir = tempfile::tempdir().unwrap();
    let at = |path: &str| dir.path().join(&path[1..]);
    for made in ["/etc/initramfs-tools/hooks", super::owner::BACKUP] {
        std::fs::create_dir_all(at(made)).unwrap();
    }
    std::fs::set_permissions(
        at(super::owner::BACKUP),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let hook = super::owned::BUILD_HOOK;
    let temporary = format!("/etc/initramfs-tools/hooks/.d13-unlink-{}", "d".repeat(64));
    let program = "a".repeat(64);
    let record = |change: &dyn Fn(&mut Owner)| {
        let mut owner = image_owner();
        owner.program_sha256 = program.clone();
        owner.owned = super::owned::hashes(&program).unwrap();
        owner.phase = "uninstalling".into();
        owner.pending = Some(Pending::Unlink {
            path: hook.into(),
            temporary: temporary.clone(),
            old: Record {
                stamp: Stamp {
                    device: 1,
                    inode: 2,
                },
                sha256: owner.owned[hook].clone(),
                mode: 0o755,
            },
        });
        change(&mut owner);
        file(
            &at(super::owner::MANIFEST),
            &serde_json::to_vec(&owner).unwrap(),
            0o600,
        );
    };
    let body = &super::owned::metadata(&program).unwrap()[hook].0;
    let accepted = || host::framework_quarantine(&mut Host::fixture(dir.path(), b""), &temporary);
    file(&at(&temporary), body, 0o755);
    assert!(!accepted().unwrap());
    for phase in ["uninstalling", "rolling_back"] {
        record(&|owner| owner.phase = phase.into());
        assert!(accepted().unwrap(), "{phase}");
    }
    let tree = || Host::fixture(dir.path(), b"").framework_tree("/etc/initramfs-tools", 0);
    tree().unwrap();
    let other = format!("/etc/initramfs-tools/hooks/.d13-unlink-{}", "e".repeat(64));
    file(&at(&other), body, 0o755);
    assert!(!host::framework_quarantine(&mut Host::fixture(dir.path(), b""), &other).unwrap());
    assert_eq!(tree().unwrap_err().code, "framework_inventory_unreviewed");
    std::fs::remove_file(at(&other)).unwrap();
    let program_changed = "b".repeat(64);
    record(&|owner| {
        owner.program_sha256 = program_changed.clone();
        owner.owned = super::owned::hashes(&program_changed).unwrap();
    });
    assert!(!accepted().unwrap());
    record(&|owner| owner.pending = None);
    assert!(!accepted().unwrap());
    record(&|_| ());
    file(&at(&temporary), b"#!/bin/sh\nforeign\n", 0o755);
    assert_eq!(accepted().unwrap_err().code, "policy_owned_changed");
    file(&at(&temporary), body, 0o644);
    assert!(accepted().is_err());
    file(&at(&temporary), body, 0o755);
    assert!(accepted().unwrap());
    // Both names never exist after our rename without replacement.
    file(&at(hook), body, 0o755);
    assert_eq!(accepted().unwrap_err().code, "policy_owned_changed");
}
