//! Review SC-7: a revision accepted in memory but not saved must not be lost
//! by a restart, and devices are not admitted while the disk lags behind.
use super::*;
use crate::group_devices::test_support::{device, owner, signed, spki};
use crate::group_devices::DeviceList;
use crate::owner_center::OwnerCenter;
use std::os::unix::fs::PermissionsExt;

struct Fixture {
    _dir: tempfile::TempDir,
    settings: GroupSettings,
    center: OwnerCenter,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let center = owner();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(state_dir.join(INCOMING_DIR)).unwrap();
    std::fs::create_dir_all(state_dir.join("ca")).unwrap();
    let record = serde_json::to_vec(&center.record().unwrap()).unwrap();
    let owner_record = dir.path().join("owner.json");
    crate::secret_file::write_private_new(&owner_record, &record).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let server_key = dir.path().join("server.key");
    crate::secret_file::write_private_new(&server_key, key.serialize_pem().as_bytes()).unwrap();
    let settings = GroupSettings {
        owner_record,
        state_dir,
        server_id: "s1".into(),
        server_key,
        ca_dir: None,
        sync_interval_secs: 60,
        startup_sync_secs: 1,
    };
    Fixture {
        _dir: dir,
        settings,
        center,
    }
}

/// Revision `revision` with `phone` (key 1), revoked or not.
fn list(center: &OwnerCenter, revision: u64, revoked: bool) -> Vec<u8> {
    let mut list = DeviceList::draft(center.group_id(), revision, now(), center.policy());
    let mut phone = device("phone", 1);
    phone.revoked = revoked;
    list.devices.push(phone);
    signed(center, &list)
}

fn deliver(settings: &GroupSettings, bytes: &[u8]) {
    std::fs::write(
        settings.state_dir.join(INCOMING_DIR).join(INCOMING_FILE),
        bytes,
    )
    .unwrap();
}

fn incoming_left(settings: &GroupSettings) -> bool {
    settings
        .state_dir
        .join(INCOMING_DIR)
        .join(INCOMING_FILE)
        .exists()
}

fn admitted(runtime: &GroupRuntime) -> bool {
    matches!(runtime.decide(Some(&spki(1))), Decision::Admit { .. })
}

/// The saved list cannot be replaced: a directory stands in its place (this
/// fails for root as well, unlike a read-only directory).
fn break_disk(settings: &GroupSettings) -> std::path::PathBuf {
    let saved = settings.state_dir.join("device-list.json");
    std::fs::remove_file(&saved).unwrap();
    std::fs::create_dir(&saved).unwrap();
    std::fs::write(saved.join("keep"), b"x").unwrap();
    saved
}

fn started(f: &Fixture) -> (Arc<GroupRuntime>, Vec<u8>) {
    let runtime = GroupRuntime::load(&f.settings).unwrap();
    let first = list(&f.center, 1, false);
    deliver(&f.settings, &first);
    assert_eq!(runtime.take_incoming(), Some(true));
    assert!(admitted(&runtime));
    assert!(!incoming_left(&f.settings));
    (runtime, first)
}

#[test]
fn group_unsaved_revocation_survives_a_restart() {
    let f = fixture();
    let (runtime, first) = started(&f);
    let saved = break_disk(&f.settings);
    deliver(&f.settings, &list(&f.center, 2, true));
    assert_eq!(runtime.take_incoming(), Some(true));
    assert_eq!(runtime.revision(), 2);
    assert!(runtime.unsaved(), "the failed save is known");
    assert!(incoming_left(&f.settings), "the revision stays in incoming");
    // Another poll while the disk still fails keeps it there.
    let _ = runtime.take_incoming();
    assert!(incoming_left(&f.settings));

    // The process dies; the disk holds what it held before the failure.
    drop(runtime);
    std::fs::remove_dir_all(&saved).unwrap();
    crate::secret_file::write_private_new(&saved, &first).unwrap();
    let restarted = GroupRuntime::load(&f.settings).unwrap();
    assert_eq!(restarted.revision(), 1);
    // The startup step applies incoming before admission.
    let _ = restarted.take_incoming();
    assert_eq!(restarted.revision(), 2);
    assert!(!restarted.unsaved());
    assert!(!incoming_left(&f.settings));
    assert!(!admitted(&restarted));
    drop(restarted);
    let again = GroupRuntime::load(&f.settings).unwrap();
    assert_eq!(again.revision(), 2, "the revocation is on disk");
}

#[test]
fn group_admission_closes_while_the_state_is_unsaved() {
    let f = fixture();
    let (runtime, _) = started(&f);
    let saved = break_disk(&f.settings);
    // Revision 2 keeps the phone: it is still refused until the disk holds it.
    deliver(&f.settings, &list(&f.center, 2, false));
    assert_eq!(runtime.take_incoming(), Some(true));
    assert!(runtime.unsaved());
    assert!(!admitted(&runtime));

    std::fs::remove_dir_all(&saved).unwrap();
    let _ = runtime.take_incoming();
    assert!(!runtime.unsaved());
    assert!(!incoming_left(&f.settings));
    assert!(admitted(&runtime));
}

#[test]
fn group_refused_incoming_is_dropped() {
    let f = fixture();
    let runtime = GroupRuntime::load(&f.settings).unwrap();
    deliver(&f.settings, b"{}");
    assert_eq!(runtime.take_incoming(), Some(false));
    assert!(!incoming_left(&f.settings));
    assert!(!runtime.unsaved());
}

/// Review r2 SC-7: a revocation adopted from a neighbor that could not be
/// saved is kept in incoming; a restart on the old disk applies it before
/// devices are admitted.
#[test]
fn group_neighbor_revocation_survives_a_restart_after_a_failed_save() {
    let f = fixture();
    let (runtime, first) = started(&f);
    let saved = break_disk(&f.settings);
    // What a neighbor sync leaves behind: the newer list in memory.
    runtime
        .state
        .write()
        .unwrap()
        .accept(&list(&f.center, 2, true), now())
        .unwrap();
    runtime.after_sync(
        "s2",
        &SyncReport {
            adopted: true,
            ..Default::default()
        },
    );
    assert!(runtime.unsaved());
    assert!(!admitted(&runtime));
    assert!(incoming_left(&f.settings), "kept for a restart");

    drop(runtime);
    std::fs::remove_dir_all(&saved).unwrap();
    crate::secret_file::write_private_new(&saved, &first).unwrap();
    let restarted = GroupRuntime::load(&f.settings).unwrap();
    assert_eq!(restarted.revision(), 1);
    let _ = restarted.take_incoming();
    assert_eq!(restarted.revision(), 2);
    assert!(!admitted(&restarted), "the revocation is not forgotten");
    assert!(!incoming_left(&f.settings));
}

/// An owner delivery as new as the neighbor's revision is not replaced.
#[test]
fn group_neighbor_revision_leaves_a_newer_owner_delivery_alone() {
    let f = fixture();
    let (runtime, _) = started(&f);
    let saved = break_disk(&f.settings);
    let owner_copy = list(&f.center, 3, true);
    deliver(&f.settings, &owner_copy);
    runtime
        .state
        .write()
        .unwrap()
        .accept(&list(&f.center, 2, true), now())
        .unwrap();
    runtime.after_sync(
        "s2",
        &SyncReport {
            adopted: true,
            ..Default::default()
        },
    );
    let waiting =
        std::fs::read(f.settings.state_dir.join(INCOMING_DIR).join(INCOMING_FILE)).unwrap();
    assert_eq!(waiting, owner_copy);
    std::fs::remove_dir_all(&saved).unwrap();
}

/// Review r3 SC-7: when the incoming copy fails as well, devices stay refused,
/// the failure is marked, and the copy is retried with the next save attempt.
#[test]
fn group_neighbor_revision_that_cannot_be_kept_is_retried() {
    let f = fixture();
    let (runtime, _) = started(&f);
    let saved = break_disk(&f.settings);
    let incoming = f.settings.state_dir.join(INCOMING_DIR);
    std::fs::remove_dir_all(&incoming).unwrap();
    std::fs::write(&incoming, b"not a directory").unwrap();
    runtime
        .state
        .write()
        .unwrap()
        .accept(&list(&f.center, 2, true), now())
        .unwrap();
    runtime.after_sync(
        "s2",
        &SyncReport {
            adopted: true,
            ..Default::default()
        },
    );
    assert!(runtime.unsaved());
    assert!(runtime.unkept.load(Ordering::SeqCst));
    assert!(!admitted(&runtime));

    // The incoming directory is usable again: the next poll keeps the copy.
    std::fs::remove_file(&incoming).unwrap();
    std::fs::create_dir(&incoming).unwrap();
    let _ = runtime.take_incoming();
    assert!(!runtime.unkept.load(Ordering::SeqCst));
    assert!(incoming_left(&f.settings));
    assert!(!admitted(&runtime));
    std::fs::remove_dir_all(&saved).unwrap();
}
