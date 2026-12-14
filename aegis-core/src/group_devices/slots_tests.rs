use super::test_support::*;
use super::{Binding, ClaimOutcome, Decision, GroupState, SlotBook};
use crate::owner_center::DAY_SECS;

const LATER: u64 = NOW + 60;

#[test]
fn first_claim_with_the_right_code_wins_and_admits() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let key = spki(7);
    assert_eq!(
        state.claim("tablet", &code(9), &key, LATER),
        ClaimOutcome::Refused
    );
    assert_eq!(
        state.claim("ghost", &code(2), &key, LATER),
        ClaimOutcome::Refused
    );
    assert_eq!(state.decide(Some(&key), LATER), Decision::Conceal);
    assert_eq!(
        state.claim("tablet", &code(2), &key, LATER),
        ClaimOutcome::Bound
    );
    assert_eq!(
        state.claim("tablet", &code(2), &key, LATER + 1),
        ClaimOutcome::AlreadyBound
    );
    assert_eq!(
        state.decide(Some(&key), LATER),
        Decision::Admit {
            device_id: "tablet".into()
        }
    );
}

#[test]
fn a_second_different_key_burns_the_slot_for_both() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let (first, second) = (spki(7), spki(8));
    assert_eq!(
        state.claim("tablet", &code(2), &first, LATER),
        ClaimOutcome::Bound
    );
    assert_eq!(
        state.claim("tablet", &code(2), &second, LATER + 1),
        ClaimOutcome::Burned
    );
    assert_eq!(state.decide(Some(&first), LATER + 2), Decision::Conceal);
    assert_eq!(state.decide(Some(&second), LATER + 2), Decision::Conceal);
    assert_eq!(
        state.claim("tablet", &code(2), &first, LATER + 3),
        ClaimOutcome::Refused
    );
    let conflict = &state.slots().conflicts()[0];
    assert_eq!(conflict.device_id, "tablet");
    assert_eq!(conflict.first_spki_sha256, hex::encode(first));
    assert_eq!(conflict.second_spki_sha256, hex::encode(second));
}

#[test]
fn slot_dies_after_its_seven_days_and_with_the_list() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let key = spki(7);
    let end = NOW + 7 * DAY_SECS;
    assert_eq!(
        state.claim("tablet", &code(2), &key, LATER),
        ClaimOutcome::Bound
    );
    assert!(matches!(
        state.decide(Some(&key), end - 1),
        Decision::Admit { .. }
    ));
    assert_eq!(state.decide(Some(&key), end), Decision::Conceal);
    let mut fresh = super::test_support::state(&center, &basic(&center, 1));
    assert_eq!(
        fresh.claim("tablet", &code(2), &key, end),
        ClaimOutcome::Refused
    );
}

#[test]
fn listed_or_already_bound_keys_cannot_take_a_slot() {
    let center = owner();
    let mut list = basic(&center, 1);
    list.slots.push(slot("watch", &code(3), NOW + DAY_SECS));
    let mut state = state(&center, &list);
    assert_eq!(
        state.claim("tablet", &code(2), &spki(1), LATER),
        ClaimOutcome::Refused
    );
    assert_eq!(
        state.claim("tablet", &code(2), &spki(7), LATER),
        ClaimOutcome::Bound
    );
    assert_eq!(
        state.claim("watch", &code(3), &spki(7), LATER),
        ClaimOutcome::Refused
    );
}

#[test]
fn neighbor_bindings_merge_and_conflicts_burn_on_both_sides() {
    let center = owner();
    let list = basic(&center, 1);
    let mut here = state(&center, &list);
    let mut there = state(&center, &list);
    assert_eq!(
        here.claim("tablet", &code(2), &spki(7), LATER),
        ClaimOutcome::Bound
    );
    assert_eq!(here.merge_slots(there.slots(), LATER), (0, 0));
    assert_eq!(there.merge_slots(here.slots(), LATER), (1, 0));
    assert!(matches!(
        there.decide(Some(&spki(7)), LATER),
        Decision::Admit { .. }
    ));

    // Украденный код: другой сервер закрепил другой ключ.
    let mut thief = state(&center, &list);
    assert_eq!(
        thief.claim("tablet", &code(2), &spki(8), LATER),
        ClaimOutcome::Bound
    );
    assert_eq!(here.merge_slots(thief.slots(), LATER + 1), (0, 1));
    assert_eq!(thief.merge_slots(here.slots(), LATER + 1), (0, 1));
    for state in [&here, &thief] {
        assert_eq!(state.decide(Some(&spki(7)), LATER + 2), Decision::Conceal);
        assert_eq!(state.decide(Some(&spki(8)), LATER + 2), Decision::Conceal);
    }
    // Расхождение записал тот, кто увидел оба ключа; второй узнал о сожжении.
    assert_eq!(here.slots().conflicts().len(), 1);
    assert!(thief.slots().conflicts().is_empty());
    assert_eq!(thief.slots().burned(), ["tablet".to_owned()]);
    assert_eq!(there.merge_slots(here.slots(), LATER + 3), (0, 1));
    assert_eq!(there.decide(Some(&spki(7)), LATER + 3), Decision::Conceal);
}

#[test]
fn foreign_slot_records_and_merges_without_a_list_are_ignored() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let mut remote = SlotBook::default();
    let mut book_state = super::test_support::state(&center, &basic(&center, 1));
    book_state.claim("tablet", &code(2), &spki(7), LATER);
    remote.clone_from(book_state.slots());
    let mut empty = GroupState::new(center.public().unwrap());
    assert_eq!(empty.merge_slots(&remote, LATER), (0, 0));
    let mut other = basic(&center, 2);
    other.slots[0].device_id = "laptop".into();
    let mut moved = super::test_support::state(&center, &other);
    assert_eq!(moved.merge_slots(&remote, LATER), (0, 0));
    let bad: SlotBook = serde_json::from_value(serde_json::json!({
        "bindings": [Binding { device_id: "tablet".into(), spki_sha256: "zz".into(), claimed_at: 1 }],
        "burned": [],
        "conflicts": [],
    }))
    .unwrap();
    assert_eq!(state.merge_slots(&bad, LATER), (0, 0));
}

#[test]
fn guessing_an_unbound_slot_burns_it_on_the_fifth_wrong_code() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let key = spki(7);
    for attempt in 1..super::SLOT_MAX_FAILURES {
        assert_eq!(
            state.claim("tablet", &code(100 + attempt), &key, LATER),
            ClaimOutcome::Refused
        );
        assert_eq!(state.slots().failures("tablet"), attempt);
    }
    assert_eq!(
        state.claim("tablet", &code(99), &key, LATER),
        ClaimOutcome::Burned
    );
    // The right code no longer helps; the burn reaches neighbors, counters do not.
    assert_eq!(
        state.claim("tablet", &code(2), &key, LATER),
        ClaimOutcome::Refused
    );
    assert_eq!(state.slots().burned(), ["tablet".to_string()]);
    let shared = state.slots().shared();
    assert_eq!(shared.failures("tablet"), 0);
    assert_eq!(shared.burned(), ["tablet".to_string()]);
}

#[test]
fn wrong_codes_do_not_burn_a_bound_slot() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let key = spki(7);
    assert_eq!(
        state.claim("tablet", &code(2), &key, LATER),
        ClaimOutcome::Bound
    );
    for attempt in 0..2 * super::SLOT_MAX_FAILURES {
        assert_eq!(
            state.claim("tablet", &code(100 + attempt), &spki(8), LATER),
            ClaimOutcome::Refused
        );
    }
    assert!(state.slots().burned().is_empty());
    assert_eq!(
        state.decide(Some(&key), LATER),
        Decision::Admit {
            device_id: "tablet".into()
        }
    );
}

/// Review SC-7: an unsaved binding is taken back only for its own key; the
/// slot is free again for the same device.
#[test]
fn an_unsaved_binding_is_withdrawn_only_for_its_key() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let key = spki(7);
    assert_eq!(
        state.claim("tablet", &code(2), &key, LATER),
        ClaimOutcome::Bound
    );
    assert!(!state.withdraw_claim("tablet", &spki(8)));
    assert!(!state.withdraw_claim("phone", &key));
    assert!(state.withdraw_claim("tablet", &key));
    assert_eq!(state.decide(Some(&key), LATER + 1), Decision::Conceal);
    assert_eq!(
        state.claim("tablet", &code(2), &key, LATER + 2),
        ClaimOutcome::Bound
    );
}
