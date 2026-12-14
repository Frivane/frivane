use super::backup::testing::FLOOR;
use super::policy::DAY_SECS;
use super::{
    BackupPassword, CenterDraft, CenterRecord, Error, GroupPolicy, OwnerCenter, OwnerKey,
    OwnerKeyStore, PrivateFileStore,
};
use crate::mldsa65::{Domain, Mldsa65KeyPair};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use std::path::Path;

fn password() -> BackupPassword {
    BackupPassword::new("owner backup passphrase".into()).unwrap()
}

fn store(directory: &Path) -> PrivateFileStore {
    PrivateFileStore::new(directory).unwrap()
}

fn verified(draft: &CenterDraft) -> super::VerifiedBackup {
    let bytes = draft.seal_backup_with(&password(), FLOOR).unwrap();
    draft.verify_backup(&bytes, &password()).unwrap()
}

#[test]
fn group_is_created_only_with_a_verified_backup_of_the_same_key() {
    let directory = tempfile::tempdir().unwrap();
    let keys = store(directory.path());
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let other = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let foreign = verified(&other);
    let group = draft.group_id().clone();
    assert_eq!(
        draft.commit(&keys, foreign).err(),
        Some(Error::BackupMismatch)
    );
    assert!(keys.load(&group).unwrap().is_none());
}

#[test]
fn backup_of_another_key_or_wrong_password_gives_no_proof() {
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let other = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let bytes = other.seal_backup_with(&password(), FLOOR).unwrap();
    assert_eq!(
        draft.verify_backup(&bytes, &password()).err(),
        Some(Error::BackupMismatch)
    );
    let own = draft.seal_backup_with(&password(), FLOOR).unwrap();
    let wrong = BackupPassword::new("owner backup passphrase?".into()).unwrap();
    assert_eq!(
        draft.verify_backup(&own, &wrong).err(),
        Some(Error::WrongPassword)
    );
}

#[test]
fn written_backup_is_read_back_from_disk_before_the_group_exists() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("owner.backup");
    let draft = CenterDraft::generate(GroupPolicy::new(2 * DAY_SECS).unwrap()).unwrap();
    let public = draft.public().unwrap();
    let proof = draft.write_backup(&path, &password()).unwrap();
    assert_eq!(
        draft.write_backup(&path, &password()).err(),
        Some(Error::Store("backup_file_exists"))
    );
    let keys = store(directory.path());
    let center = draft.commit(&keys, proof).unwrap();
    assert_eq!(center.public().unwrap(), public);
    assert_eq!(center.policy().device_list_lifetime_secs(), 2 * DAY_SECS);
    let reopened = OwnerCenter::open(&keys, center.group_id()).unwrap();
    assert_eq!(reopened.public().unwrap(), public);
}

#[test]
fn restore_on_another_computer_signs_for_the_same_group() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let bytes = draft.seal_backup_with(&password(), FLOOR).unwrap();
    let proof = draft.verify_backup(&bytes, &password()).unwrap();
    let original = draft.commit(&store(first.path()), proof).unwrap();
    let restored = OwnerCenter::restore(&bytes, &password(), &store(second.path())).unwrap();
    assert_eq!(restored.group_id(), original.group_id());
    assert_eq!(restored.policy(), original.policy());
    let ed = Domain::new(b"AEGIS-OWNER-TEST-ED25519\0").unwrap();
    let pq = Domain::new(b"AEGIS-OWNER-TEST-MLDSA65\0").unwrap();
    let signature = restored.sign(ed, pq, b"device list").unwrap();
    signature
        .verify(&original.public().unwrap(), ed, pq, b"device list")
        .unwrap();
    let again = OwnerCenter::open(&store(second.path()), original.group_id()).unwrap();
    assert_eq!(again.public().unwrap(), original.public().unwrap());
}

#[test]
fn restore_is_idempotent_and_never_overwrites_a_different_record() {
    let directory = tempfile::tempdir().unwrap();
    let keys = store(directory.path());
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let group = draft.group_id().clone();
    let bytes = draft.seal_backup_with(&password(), FLOOR).unwrap();
    OwnerCenter::restore(&bytes, &password(), &keys).unwrap();
    OwnerCenter::restore(&bytes, &password(), &keys).unwrap();
    let other = tempfile::tempdir().unwrap();
    let occupied = store(other.path());
    occupied
        .insert_new(&group, b"different stored record")
        .unwrap();
    assert_eq!(
        OwnerCenter::restore(&bytes, &password(), &occupied).err(),
        Some(Error::Exists)
    );
    assert_eq!(
        occupied.load(&group).unwrap().unwrap().as_slice(),
        b"different stored record"
    );
}

#[test]
fn restore_rejects_wrong_password_and_damaged_file_without_writing() {
    let directory = tempfile::tempdir().unwrap();
    let keys = store(directory.path());
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let mut bytes = draft.seal_backup_with(&password(), FLOOR).unwrap();
    let wrong = BackupPassword::new("owner backup passphrasE".into()).unwrap();
    assert_eq!(
        OwnerCenter::restore(&bytes, &wrong, &keys).err(),
        Some(Error::WrongPassword)
    );
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    assert_eq!(
        OwnerCenter::restore(&bytes, &password(), &keys).err(),
        Some(Error::Damaged)
    );
    assert!(keys.load(draft.group_id()).unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn restore_file_accepts_ordinary_permissions_of_a_carried_copy() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("from-usb.backup");
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    std::fs::write(&path, draft.seal_backup_with(&password(), FLOOR).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let keys_dir = tempfile::tempdir().unwrap();
    let center = OwnerCenter::restore_file(&path, &password(), &store(keys_dir.path())).unwrap();
    assert_eq!(center.group_id(), draft.group_id());
    let missing = directory.path().join("missing.backup");
    assert_eq!(
        OwnerCenter::restore_file(&missing, &password(), &store(keys_dir.path())).err(),
        Some(Error::Store("backup_file_unreadable"))
    );
}

#[test]
fn open_without_a_stored_key_is_missing() {
    let directory = tempfile::tempdir().unwrap();
    let group = OwnerKey::generate().unwrap().group_id().unwrap();
    assert_eq!(
        OwnerCenter::open(&store(directory.path()), &group).err(),
        Some(Error::Missing)
    );
}

#[test]
fn fleet_directory_keys_become_the_owner_key() {
    let ed = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pq = Mldsa65KeyPair::generate().unwrap();
    let private = pq.private_key().unwrap();
    let draft =
        CenterDraft::from_fleet_keys(ed.as_ref(), &private, GroupPolicy::default()).unwrap();
    let public = draft.public().unwrap();
    assert_eq!(
        public.mldsa65.as_slice(),
        pq.public_key().unwrap().as_slice()
    );
    let expected = OwnerKey::from_parts(ed.as_ref(), &private).unwrap();
    assert_eq!(draft.group_id(), &expected.group_id().unwrap());
}

#[test]
fn public_record_round_trips_and_is_checked_against_the_group() {
    let directory = tempfile::tempdir().unwrap();
    let draft = CenterDraft::generate(GroupPolicy::new(DAY_SECS).unwrap()).unwrap();
    let proof = verified(&draft);
    let center = draft.commit(&store(directory.path()), proof).unwrap();
    let record = center.record().unwrap();
    let text = serde_json::to_string(&record).unwrap();
    let parsed: CenterRecord = serde_json::from_str(&text).unwrap();
    let (group, public, policy) = parsed.public().unwrap();
    assert_eq!(&group, center.group_id());
    assert_eq!(public, center.public().unwrap());
    assert_eq!(policy.device_list_lifetime_secs(), DAY_SECS);
    let mut swapped = record.clone();
    swapped.ed25519_public = hex::encode([7u8; 32]);
    assert_eq!(swapped.public().err(), Some(Error::Format));
    let mut upper = record.clone();
    upper.group_id = upper.group_id.to_uppercase();
    assert_eq!(upper.public().err(), Some(Error::Format));
    let mut extra: serde_json::Value = serde_json::from_str(&text).unwrap();
    extra["private_key"] = "x".into();
    assert!(serde_json::from_value::<CenterRecord>(extra).is_err());
}
