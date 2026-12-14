use super::install_plan_tests::facts;
use super::test_support::{owner, NOW};
use super::*;

#[test]
fn removal_drops_servers_from_the_list_and_revokes_their_entries() {
    let center = owner();
    let (group, public, _) = center.record().unwrap().public().unwrap();
    let made = plan(
        &center,
        &[facts("a", 1), facts("b", 2), facts("c", 3)],
        &[],
        1,
        NOW,
    )
    .unwrap();
    let gone = remove_servers(
        &center,
        &made.server_list,
        &made.device_list,
        &["b"],
        NOW + 60,
    )
    .unwrap();
    let fleet = verify_server_list(&gone.server_list, &group, &public, NOW + 60, None).unwrap();
    let ids: Vec<&str> = fleet.servers().iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["a", "c"]);
    assert_eq!(fleet.checkpoint().map(|c| c.revision), Some(2));
    let list = verify(&gone.device_list, &public).unwrap();
    assert_eq!(list.list().revision, 2);
    let b = list
        .list()
        .devices
        .iter()
        .find(|d| d.device_id == "b")
        .unwrap();
    assert!(b.revoked);
    assert!(list
        .list()
        .devices
        .iter()
        .filter(|d| d.device_id != "b")
        .all(|d| !d.revoked));
}

#[test]
fn removal_refuses_unknown_or_every_server_and_foreign_lists() {
    let center = owner();
    let made = plan(&center, &[facts("a", 1), facts("b", 2)], &[], 1, NOW).unwrap();
    assert!(remove_servers(&center, &made.server_list, &made.device_list, &["x"], NOW).is_err());
    assert!(remove_servers(
        &center,
        &made.server_list,
        &made.device_list,
        &["a", "b"],
        NOW
    )
    .is_err());
    assert!(remove_servers(&center, &made.server_list, &made.device_list, &[], NOW).is_err());
    let other = owner();
    assert!(remove_servers(&other, &made.server_list, &made.device_list, &["a"], NOW).is_err());
}
