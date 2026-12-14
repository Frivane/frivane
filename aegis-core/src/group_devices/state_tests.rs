use super::test_support::*;
use super::{Accepted, Decision, Error, GroupState, GroupStore, CLOCK_SKEW_SECS};

#[test]
fn revisions_only_grow_and_equal_revision_must_be_identical() {
    let center = owner();
    let mut state = GroupState::new(center.public().unwrap());
    let two = signed(&center, &basic(&center, 2));
    assert_eq!(state.accept(&two, NOW), Ok(Accepted::New));
    assert_eq!(state.floor(), 2);
    assert_eq!(state.accept(&two, NOW), Ok(Accepted::Same));
    let one = signed(&center, &basic(&center, 1));
    assert_eq!(state.accept(&one, NOW), Err(Error::Stale));
    let mut other_two = basic(&center, 2);
    other_two.devices[0].revoked = true;
    assert_eq!(
        state.accept(&signed(&center, &other_two), NOW),
        Err(Error::Stale)
    );
    let three = signed(&center, &basic(&center, 3));
    assert_eq!(state.accept(&three, NOW), Ok(Accepted::New));
    assert_eq!((state.revision(), state.floor()), (3, 3));
}

#[test]
fn expired_and_future_lists_are_refused() {
    let center = owner();
    let mut state = GroupState::new(center.public().unwrap());
    let list = basic(&center, 1);
    let bytes = signed(&center, &list);
    assert_eq!(state.accept(&bytes, list.expires_at), Err(Error::Expired));
    assert_eq!(
        state.accept(&bytes, NOW - CLOCK_SKEW_SECS - 1),
        Err(Error::NotYetValid)
    );
    assert_eq!(
        state.accept(&bytes, NOW - CLOCK_SKEW_SECS),
        Ok(Accepted::New)
    );
}

#[test]
fn only_a_listed_revoked_key_is_refused_everything_unknown_is_concealed() {
    let center = owner();
    let mut list = basic(&center, 1);
    list.devices.push(device("old-laptop", 3));
    list.devices[1].revoked = true;
    let server_key = spki(4);
    list.devices.push(server("relay-b", &server_key));
    let state = state(&center, &list);
    assert_eq!(
        state.decide(Some(&spki(1)), NOW),
        Decision::Admit {
            device_id: "phone".into()
        }
    );
    assert_eq!(state.decide(Some(&spki(3)), NOW), Decision::Revoked);
    assert!(state.is_listed_revoked(&spki(3)));
    assert!(!state.is_listed_revoked(&spki(9)));
    assert_eq!(state.decide(Some(&spki(9)), NOW), Decision::Conceal);
    assert_eq!(state.decide(None, NOW), Decision::Conceal);
    assert_eq!(
        state.decide(Some(&server_key), NOW),
        Decision::PeerServer {
            device_id: "relay-b".into()
        }
    );
    // Истёк: устройствам закрыто, отзыв остаётся, соседи сверяются дальше.
    let after = list.expires_at;
    assert_eq!(state.decide(Some(&spki(1)), after), Decision::Conceal);
    assert_eq!(state.decide(Some(&spki(3)), after), Decision::Revoked);
    assert!(matches!(
        state.decide(Some(&server_key), after),
        Decision::PeerServer { .. }
    ));
    let empty = GroupState::new(center.public().unwrap());
    assert_eq!(empty.decide(Some(&spki(1)), NOW), Decision::Conceal);
}

#[test]
fn store_round_trip_keeps_floor_and_refuses_a_rolled_back_list() {
    let dir = tempfile::tempdir().unwrap();
    let store = GroupStore::new(dir.path()).unwrap();
    let center = owner();
    let public = center.public().unwrap();
    let one = signed(&center, &basic(&center, 1));
    let mut state = GroupState::new(public.clone());
    state.accept(&one, NOW).unwrap();
    state
        .accept(&signed(&center, &basic(&center, 5)), NOW)
        .unwrap();
    store.save(&state).unwrap();
    let loaded = store.load(public.clone()).unwrap();
    assert_eq!((loaded.revision(), loaded.floor()), (5, 5));
    assert!(matches!(
        loaded.decide(Some(&spki(1)), NOW),
        Decision::Admit { .. }
    ));
    // Кто-то подложил старую ревизию: она не загружается, граница остаётся.
    std::fs::write(dir.path().join("device-list.json"), &one).unwrap();
    let rolled = store.load(public.clone()).unwrap();
    assert_eq!((rolled.revision(), rolled.floor()), (0, 5));
    assert_eq!(rolled.decide(Some(&spki(1)), NOW), Decision::Conceal);
    // Сбой между записью списка и границы: граница поднимается до списка.
    std::fs::write(
        dir.path().join("device-list.json"),
        signed(&center, &basic(&center, 7)),
    )
    .unwrap();
    assert_eq!(store.load(public.clone()).unwrap().floor(), 7);
    std::fs::write(dir.path().join("device-list.floor"), b"07").unwrap();
    assert_eq!(store.load(public.clone()).err(), Some(Error::Format));
    std::fs::write(dir.path().join("device-list.floor"), b"9").unwrap();
    std::fs::write(dir.path().join("device-slots.json"), b"{}").unwrap();
    assert_eq!(store.load(public).err(), Some(Error::Format));
    assert!(GroupStore::new("relative/dir").is_err());
}

#[test]
fn a_new_revision_drops_slots_the_owner_already_resolved() {
    let center = owner();
    let mut state = state(&center, &basic(&center, 1));
    let tablet = spki(7);
    state.claim("tablet", &code(2), &tablet, NOW + 10);
    assert!(matches!(
        state.decide(Some(&tablet), NOW + 20),
        Decision::Admit { .. }
    ));
    // Владелец вносит ключ в список своей подписью и убирает место.
    let mut next = basic(&center, 2);
    next.slots.clear();
    next.devices.push(device("tablet", 7));
    state.accept(&signed(&center, &next), NOW + 30).unwrap();
    assert!(state.slots().bindings().is_empty());
    assert_eq!(
        state.decide(Some(&tablet), NOW + 40),
        Decision::Admit {
            device_id: "tablet".into()
        }
    );
}
