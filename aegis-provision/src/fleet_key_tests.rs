use super::*;
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
};

#[test]
fn second_key_rejects_bad_custody_and_never_replaces_existing_material() {
    let dir = tempfile::tempdir().unwrap();
    let key = initialize(dir.path()).unwrap();
    let public = key.public_key().unwrap();
    assert!(load(dir.path()).unwrap().public_key().unwrap() == public);
    fs::set_permissions(dir.path().join(KEY), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(dir.path()).is_err());
    fs::set_permissions(dir.path().join(KEY), fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(dir.path().join(KEY), dir.path().join("alias")).unwrap();
    assert!(initialize(dir.path()).is_err());
    fs::remove_file(dir.path().join("alias")).unwrap();
    fs::rename(dir.path().join(KEY), dir.path().join("held-key")).unwrap();
    symlink("held-key", dir.path().join(KEY)).unwrap();
    assert!(initialize(dir.path()).is_err());
    fs::remove_file(dir.path().join(KEY)).unwrap();
    // Missing private key with an existing public pin cannot trigger regeneration.
    assert!(initialize(dir.path()).is_err());
    assert!(!dir.path().join(KEY).exists());
    fs::rename(dir.path().join("held-key"), dir.path().join(KEY)).unwrap();
    for length in [32, 4031, 4033] {
        fs::write(dir.path().join(KEY), vec![0; length]).unwrap();
        assert!(initialize(dir.path()).is_err());
        assert_eq!(
            fs::metadata(dir.path().join(KEY)).unwrap().len(),
            length as u64
        );
    }
}
