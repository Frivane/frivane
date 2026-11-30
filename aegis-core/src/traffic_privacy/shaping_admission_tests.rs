//! Audit 35: aggregate authenticated shaping workers and buffer caps are
//! admitted before spawn, on the actual paced shaper attach path.
use super::super::shaper::{attach_regulated_owned, ShaperConfig};
use super::*;
use std::time::Duration;

fn config(buffer_bytes: usize) -> ShaperConfig {
    ShaperConfig {
        payload_bytes: if buffer_bytes >= 4096 { 4096 } else { 32 },
        cadence: Duration::from_millis(2),
        buffer_bytes,
        max_wire_bytes: 100_000,
        io_timeout: Duration::from_secs(1),
        session_timeout: Duration::from_secs(5),
        max_queue_delay: Duration::from_secs(400),
    }
}

fn owner(admission: &ShapingAdmission) -> ShapingCleanupOwner {
    ShapingCleanupOwner::new().with_shaping_admission(admission.clone())
}

async fn until(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("fixture condition");
}

#[tokio::test]
async fn worker_bound_refuses_before_spawn_and_releases_on_cancellation() {
    let admission = ShapingAdmission::new(1, 1 << 20);
    let (first_wire, _first_peer) = tokio::io::duplex(4096);
    let first_owner = owner(&admission);
    let first = attach_regulated_owned(first_wire, config(64), None, Some(&first_owner)).unwrap();
    assert_eq!(admission.active_workers(), 1);

    let (second_wire, mut second_peer) = tokio::io::duplex(4096);
    let second_owner = owner(&admission);
    let refused = attach_regulated_owned(second_wire, config(64), None, Some(&second_owner))
        .err()
        .expect("aggregate worker bound refuses");
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        second_owner.observation().registered,
        0,
        "no worker spawned"
    );
    let mut wire = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut second_peer, &mut wire)
        .await
        .unwrap();
    assert!(wire.is_empty(), "refused session wrote nothing");

    // Cancellation of the admitted session returns its reservation.
    drop(first);
    first_owner
        .cancel_and_join_until(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    until(|| admission.active_workers() == 0).await;
    let (third_wire, _third_peer) = tokio::io::duplex(4096);
    let third_owner = owner(&admission);
    let third = attach_regulated_owned(third_wire, config(64), None, Some(&third_owner)).unwrap();
    assert_eq!(admission.active_workers(), 1);
    drop(third);
    drop(third_owner);
    until(|| admission.active_workers() == 0).await;
}

#[tokio::test]
async fn buffer_budget_refuses_a_session_whose_caps_do_not_fit() {
    // Each session reserves both duplex directions: 2 x 64 KiB.
    let admission = ShapingAdmission::new(16, 3 * 64 * 1024);
    let (first_wire, _first_peer) = tokio::io::duplex(4096);
    let first_owner = owner(&admission);
    let first =
        attach_regulated_owned(first_wire, config(64 * 1024), None, Some(&first_owner)).unwrap();
    let (second_wire, _second_peer) = tokio::io::duplex(4096);
    let second_owner = owner(&admission);
    let refused = attach_regulated_owned(second_wire, config(64 * 1024), None, Some(&second_owner))
        .err()
        .expect("aggregate buffer budget refuses");
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
    // A smaller session still fits the remaining budget.
    let (small_wire, _small_peer) = tokio::io::duplex(4096);
    let small_owner = owner(&admission);
    let small = attach_regulated_owned(small_wire, config(64), None, Some(&small_owner)).unwrap();
    assert_eq!(admission.active_workers(), 2);
    drop((first, small, first_owner, small_owner));
    until(|| admission.active_workers() == 0).await;
}
