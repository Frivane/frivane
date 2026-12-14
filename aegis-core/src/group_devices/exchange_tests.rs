use super::test_support::*;
use super::{startup_sync, sync, ClaimOutcome, Decision, Error, GroupState, SharedState, SyncRole};
use std::time::Duration;

async fn pair(
    a: &SharedState,
    b: &SharedState,
    now: u64,
) -> (
    super::Result<super::SyncReport>,
    super::Result<super::SyncReport>,
) {
    let (mut left, mut right) = tokio::io::duplex(256 * 1024);
    tokio::join!(
        sync(&mut left, a, SyncRole::Initiator, now),
        sync(&mut right, b, SyncRole::Responder, now)
    )
}

#[tokio::test]
async fn the_older_side_adopts_the_newer_revision_from_either_direction() {
    let center = owner();
    let old = state(&center, &basic(&center, 1)).shared();
    let mut newer = basic(&center, 2);
    newer.devices[0].revoked = true;
    let new = state(&center, &newer).shared();
    let (from_old, from_new) = pair(&old, &new, NOW).await;
    let (from_old, from_new) = (from_old.unwrap(), from_new.unwrap());
    assert!(from_old.adopted);
    assert_eq!(from_old.peer_revision, Some(2));
    assert!(!from_new.adopted);
    assert_eq!(from_new.peer_revision, Some(1));
    assert_eq!(old.read().unwrap().revision(), 2);
    assert_eq!(
        old.read().unwrap().decide(Some(&spki(1)), NOW),
        Decision::Revoked
    );
    // Повторная сверка ничего не меняет.
    let (again, _) = pair(&new, &old, NOW).await;
    assert!(!again.unwrap().changed());
}

#[tokio::test]
async fn bindings_travel_and_a_conflict_burns_on_both_servers() {
    let center = owner();
    let list = basic(&center, 1);
    let a = state(&center, &list).shared();
    let b = state(&center, &list).shared();
    let c = state(&center, &list).shared();
    assert_eq!(
        a.write().unwrap().claim("tablet", &code(2), &spki(7), NOW),
        ClaimOutcome::Bound
    );
    let (_, to_b) = pair(&a, &b, NOW).await;
    assert_eq!(to_b.unwrap().bindings_added, 1);
    assert!(matches!(
        b.read().unwrap().decide(Some(&spki(7)), NOW),
        Decision::Admit { .. }
    ));
    assert_eq!(
        c.write().unwrap().claim("tablet", &code(2), &spki(8), NOW),
        ClaimOutcome::Bound
    );
    let (from_c, from_b) = pair(&c, &b, NOW + 1).await;
    assert_eq!(from_c.unwrap().burned, 1);
    assert_eq!(from_b.unwrap().burned, 1);
    for state in [&b, &c] {
        let state = state.read().unwrap();
        assert_eq!(state.decide(Some(&spki(7)), NOW + 2), Decision::Conceal);
        assert_eq!(state.decide(Some(&spki(8)), NOW + 2), Decision::Conceal);
        assert_eq!(state.slots().conflicts().len(), 1);
    }
}

#[tokio::test]
async fn foreign_group_garbage_and_forged_lists_are_refused() {
    let center = owner();
    let other = owner();
    let ours = state(&center, &basic(&center, 1)).shared();
    let theirs = state(&other, &basic(&other, 5)).shared();
    let (left, right) = pair(&ours, &theirs, NOW).await;
    assert_eq!(left.err(), Some(Error::Group));
    assert_eq!(right.err(), Some(Error::Group));
    assert_eq!(ours.read().unwrap().revision(), 1);

    let (mut left, mut right) = tokio::io::duplex(4096);
    let garbage = async {
        use tokio::io::AsyncWriteExt;
        right.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        right.shutdown().await.unwrap();
    };
    let (result, ()) = tokio::join!(sync(&mut left, &ours, SyncRole::Responder, NOW), garbage);
    assert_eq!(result.err(), Some(Error::Protocol));
}

#[tokio::test]
async fn startup_asks_every_neighbor_within_the_budget() {
    let center = owner();
    let mut list = basic(&center, 1);
    list.devices.push(server("relay-a", &spki(10)));
    list.devices.push(server("relay-b", &spki(11)));
    list.devices.push(server("relay-c", &spki(12)));
    let mut newer = list.clone();
    newer.revision = 2;
    let me = state(&center, &list).shared();
    let fresh = state(&center, &newer).shared();
    let started = tokio::time::Instant::now();
    let results = startup_sync(
        &me,
        "relay-a",
        |id: String| {
            let fresh = fresh.clone();
            async move {
                let (left, mut right) = tokio::io::duplex(256 * 1024);
                if id == "relay-b" {
                    tokio::spawn(async move {
                        let _ = sync(&mut right, &fresh, SyncRole::Responder, NOW).await;
                    });
                } else {
                    // relay-c молчит: держит поток и не отвечает.
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        drop(right);
                    });
                }
                Ok(left)
            }
        },
        Duration::from_millis(300),
        || NOW,
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    let mut ids: Vec<_> = results.iter().map(|(id, _)| id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["relay-b", "relay-c"]);
    for (id, result) in &results {
        match id.as_str() {
            "relay-b" => assert!(result.as_ref().unwrap().adopted),
            _ => assert_eq!(result.as_ref().err(), Some(&Error::Protocol)),
        }
    }
    assert_eq!(me.read().unwrap().revision(), 2);
    let alone = GroupState::new(center.public().unwrap()).shared();
    let none = startup_sync(
        &alone,
        "relay-a",
        |_| async { Err::<tokio::io::DuplexStream, _>(std::io::Error::other("unused")) },
        Duration::from_millis(10),
        || NOW,
    )
    .await;
    assert!(none.is_empty());
}
