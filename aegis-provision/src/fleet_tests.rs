use super::*;

pub(crate) fn manifest() -> Manifest {
    Manifest {
        schema: aegis_core::own_fleet::SCHEMA.into(),
        fleet_id: "ab".repeat(32),
        revision: 1,
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 200,
        home_exits: Vec::new(),
        servers: vec![Server {
            id: "one".into(),
            relay: "192.0.2.1:443".parse().unwrap(),
            enrollment: "192.0.2.1:9445".parse().unwrap(),
            outer_server_name: "relay.example.invalid".into(),
            inner_server_name: "inner.example.invalid".into(),
            enrollment_server_name: "enroll.example.invalid".into(),
            outer_ca_sha256: "cd".repeat(32),
            inner_ca_sha256: "ef".repeat(32),
            device_ca_sha256: "11".repeat(32),
            role: Default::default(),
            exit_country: None,
        }],
    }
}

#[test]
fn add_remove_resign_and_increase_the_revision_without_changing_trust() {
    let (key, public) = crate::generate_keypair().unwrap();
    let body = manifest();
    let trust = trust_for(&body, public).unwrap();
    let first = sign(body.clone(), &key, 100).unwrap();
    let accepted = trust.verify(&first, 100, None).unwrap();
    let mut second = body.servers[0].clone();
    second.id = "two".into();
    second.relay = "192.0.2.2:443".parse().unwrap();
    let added = edit(&first, &key, Edit::Add(Box::new(second)), 201, 101).unwrap();
    let fleet = trust.verify(&added, 101, accepted.checkpoint()).unwrap();
    assert_eq!(fleet.servers().len(), 2);
    assert_eq!(fleet.checkpoint().unwrap().revision, 2);
    let removed = edit(&added, &key, Edit::Remove("one".into()), 202, 102).unwrap();
    let fleet = trust.verify(&removed, 102, fleet.checkpoint()).unwrap();
    assert_eq!(fleet.servers()[0].id, "two");
    assert_eq!(fleet.checkpoint().unwrap().revision, 3);
}

#[test]
fn edit_rejects_the_wrong_key_empty_fleet_unknown_server_and_revision_overflow() {
    let (key, _) = crate::generate_keypair().unwrap();
    let (wrong, _) = crate::generate_keypair().unwrap();
    let first = sign(manifest(), &key, 100).unwrap();
    assert!(edit(&first, &wrong, Edit::Remove("one".into()), 201, 101).is_err());
    assert!(edit(&first, &key, Edit::Remove("one".into()), 201, 101).is_err());
    assert!(edit(&first, &key, Edit::Remove("missing".into()), 201, 101).is_err());
    let mut full = manifest();
    full.revision = u64::MAX;
    let first = sign(full, &key, 100).unwrap();
    assert!(edit(&first, &key, Edit::Refresh, 201, 101).is_err());
}

#[test]
fn an_expired_list_can_be_renewed_offline_but_a_backwards_clock_cannot() {
    let (key, public) = crate::generate_keypair().unwrap();
    let body = manifest();
    let first = sign(body.clone(), &key, 100).unwrap();
    let renewed = edit(&first, &key, Edit::Refresh, 400, 300).unwrap();
    assert!(trust_for(&body, public)
        .unwrap()
        .verify(&renewed, 300, None)
        .is_ok());
    assert!(edit(&first, &key, Edit::Refresh, 200, 99).is_err());
}
