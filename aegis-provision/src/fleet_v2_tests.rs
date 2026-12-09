use super::*;
#[cfg(unix)]
use crate::fleet_store::{self, LIST, MLDSA_KEY, MLDSA_PUBLIC};
use aegis_core::mldsa65::Mldsa65KeyPair;

#[test]
fn owner_signs_both_and_cannot_edit_with_only_one_key() {
    let (ed, public) = crate::generate_keypair().unwrap();
    let pq = Mldsa65KeyPair::generate().unwrap();
    let mut body = tests::manifest();
    body.schema = "aegis_fleet_servers_v2".into();
    let bytes = sign_v2(body.clone(), &ed, &pq, 100).unwrap();
    let mut trust = trust_for(&body, public).unwrap();
    trust.mldsa65_key = Some(pq.public_key().unwrap());
    trust.verify(&bytes, 100, None).unwrap();
    let next = edit_v2(&bytes, &ed, &pq, Edit::Refresh, 301, 201).unwrap();
    trust.verify(&next, 201, None).unwrap();
    assert!(edit(&bytes, &ed, Edit::Refresh, 301, 201).is_err());
    let wrong = Mldsa65KeyPair::generate().unwrap();
    assert!(edit_v2(&bytes, &ed, &wrong, Edit::Refresh, 301, 201).is_err());
    let (wrong, _) = crate::generate_keypair().unwrap();
    assert!(edit_v2(&bytes, &wrong, &pq, Edit::Refresh, 301, 201).is_err());
}

#[cfg(unix)]
#[test]
fn owner_store_preserves_independent_keys_and_exports_public_binding() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let mut body = tests::manifest();
    body.schema = "aegis_fleet_servers_v2".into();
    fleet_store::initialize(dir.path(), body, 100).unwrap();
    let private = zeroize::Zeroizing::new(fs::read(dir.path().join(MLDSA_KEY)).unwrap());
    assert_eq!(private.len(), 4032);
    assert_eq!(
        fs::metadata(dir.path().join(MLDSA_KEY))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fleet_store::change(dir.path(), Edit::Refresh, 301, 201).unwrap();
    assert!(fs::read(dir.path().join(MLDSA_KEY)).unwrap().as_slice() == private.as_slice());
    let binding: serde_json::Value =
        serde_json::from_slice(&fleet_store::binding(dir.path(), &"aa".repeat(32), 201).unwrap())
            .unwrap();
    assert_eq!(binding["version"], 2);
    assert_eq!(binding["mldsa65_key"].as_str().unwrap().len(), 3904);
    fs::remove_file(dir.path().join(MLDSA_KEY)).unwrap();
    fs::remove_file(dir.path().join(fleet_store::KEY)).unwrap();
    assert!(fleet_store::envelope(dir.path(), 201)
        .unwrap()
        .contains("Version: 2"));
    assert!(fleet_store::change(dir.path(), Edit::Refresh, 302, 202).is_err());
    assert!(dir.path().join(LIST).exists());
    fs::remove_file(dir.path().join(MLDSA_PUBLIC)).unwrap();
    assert!(fleet_store::envelope(dir.path(), 201).is_err());
}

#[cfg(unix)]
#[test]
fn explicit_upgrade_keeps_ed_key_increases_revision_and_never_resumes_v1() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    fleet_store::initialize(dir.path(), tests::manifest(), 100).unwrap();
    assert!(!dir.path().join(MLDSA_KEY).exists());
    let ed_public = fs::read(dir.path().join(fleet_store::PUBLIC)).unwrap();
    fleet_store::upgrade_v2(dir.path(), 301, 201).unwrap();
    assert!(fs::read(dir.path().join(fleet_store::PUBLIC)).unwrap() == ed_public);
    let bytes = fs::read(dir.path().join(LIST)).unwrap();
    let document = Document::parse(&bytes).unwrap();
    assert_eq!(document.version(), 2);
    assert_eq!(document.manifest().revision, 2);
    assert!(fleet_store::upgrade_v2(dir.path(), 302, 202).is_err());
    let ed = aegis_core::secret_file::read(&dir.path().join(fleet_store::KEY), 4096).unwrap();
    let legacy = sign(tests::manifest(), &ed, 100).unwrap();
    fs::write(dir.path().join(LIST), legacy).unwrap();
    assert!(fleet_store::change(dir.path(), Edit::Refresh, 301, 201).is_err());
    assert!(fleet_store::envelope(dir.path(), 100).is_err());
}
