use super::install_plan_tests::facts;
use super::test_support::{owner, NOW};
use super::*;

#[test]
fn addition_lists_the_new_server_with_the_group_device_ca() {
    let center = owner();
    let (group, public, _) = center.record().unwrap().public().unwrap();
    let made = plan(
        &center,
        &[facts("a", 1), facts("b", 2)],
        &["laptop"],
        1,
        NOW,
    )
    .unwrap();
    let added = add_servers(
        &center,
        &made.server_list,
        &made.device_list,
        &[facts("c", 3)],
        NOW + 60,
    )
    .unwrap();
    let fleet = verify_server_list(&added.server_list, &group, &public, NOW + 60, None).unwrap();
    let ids: Vec<&str> = fleet.servers().iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["a", "b", "c"]);
    assert_eq!(fleet.checkpoint().map(|c| c.revision), Some(2));
    let device_cas: Vec<&str> = fleet
        .servers()
        .iter()
        .map(|s| s.device_ca_sha256.as_str())
        .collect();
    assert!(device_cas.iter().all(|ca| *ca == device_cas[0]));
    assert_eq!(added.ca_files.len(), 2);
    let list = verify(&added.device_list, &public).unwrap();
    assert_eq!(list.list().revision, 2);
    assert!(list
        .list()
        .devices
        .iter()
        .any(|d| d.device_id == "c" && d.role == list::Role::Server && !d.revoked));
    // The slot of the first install stays as it was.
    assert_eq!(list.list().slots, made.list.slots);
}

#[test]
fn addition_refuses_a_taken_id_or_key_and_a_foreign_owner() {
    let center = owner();
    let made = plan(
        &center,
        &[facts("a", 1), facts("b", 2)],
        &["laptop"],
        1,
        NOW,
    )
    .unwrap();
    let add = |f: &[install_plan::ServerFacts]| {
        add_servers(&center, &made.server_list, &made.device_list, f, NOW)
    };
    assert!(add(&[facts("a", 9)]).is_err());
    assert!(add(&[facts("laptop", 9)]).is_err());
    let mut same_key = facts("c", 9);
    same_key.server_spki_sha256 = facts("b", 2).server_spki_sha256;
    assert!(add(&[same_key]).is_err());
    assert!(add(&[]).is_err());
    // A removed server's id stays taken: its entry is revoked, not gone.
    let gone = remove_servers(&center, &made.server_list, &made.device_list, &["b"], NOW).unwrap();
    assert!(add_servers(
        &center,
        &gone.server_list,
        &gone.device_list,
        &[facts("b", 7)],
        NOW
    )
    .is_err());
    let other = owner();
    assert!(add_servers(
        &other,
        &made.server_list,
        &made.device_list,
        &[facts("c", 3)],
        NOW
    )
    .is_err());
}
