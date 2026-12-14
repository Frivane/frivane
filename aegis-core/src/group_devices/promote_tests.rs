use super::test_support::{code, draft, owner, slot, spki, NOW};
use super::*;

fn binding(id: &str, key: u8) -> Binding {
    Binding {
        device_id: id.into(),
        spki_sha256: hex::encode(spki(key)),
        claimed_at: NOW,
    }
}

#[test]
fn a_bound_slot_becomes_a_device_entry_in_the_next_revision() {
    let center = owner();
    let mut list = draft(&center, 4);
    list.slots.push(slot("laptop", &code(1), NOW + 3_600));
    list.slots.push(slot("old", &code(2), NOW - 1));
    let bindings = [
        binding("laptop", 40),
        // No slot in the list: never promoted.
        binding("ghost", 41),
    ];
    let (next, moved) = promote(&list, &bindings, NOW, center.policy()).unwrap();
    assert_eq!(moved, vec!["laptop".to_string()]);
    assert_eq!(next.revision, 5);
    assert!(next.slots.is_empty(), "bound and expired slots are gone");
    let entry = next
        .devices
        .iter()
        .find(|d| d.device_id == "laptop")
        .unwrap();
    assert_eq!(entry.spki_sha256, hex::encode(spki(40)));
    assert_eq!(entry.role, Role::Device);
    assert!(!entry.revoked);
    assert!(next.devices.iter().all(|d| d.device_id != "ghost"));
    sign(&center, &next).unwrap();
}

#[test]
fn burned_slots_are_not_read_as_bindings() {
    let center = owner();
    let mut list = draft(&center, 1);
    list.slots.push(slot("laptop", &code(1), NOW + 3_600));
    let mut book = SlotBook::default();
    assert_eq!(
        book.claim(&list, "laptop", &code(1), &spki(40), NOW),
        ClaimOutcome::Bound
    );
    let json = serde_json::to_vec(&book).unwrap();
    assert_eq!(read_bindings(&json).unwrap().len(), 1);
    book.merge_binding(&list, &binding("laptop", 41), NOW);
    let json = serde_json::to_vec(&book).unwrap();
    assert!(read_bindings(&json).unwrap().is_empty());
}
