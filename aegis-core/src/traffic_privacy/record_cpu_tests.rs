use super::super::{bittraps::*, cover_control::*};
use super::*;
use rand::{rngs::StdRng, SeedableRng};
use std::time::Duration;
use zeroize::Zeroizing;

#[path = "record_cpu_behavior_tests.rs"]
mod behavior_tests;

fn cover() -> (CoverModel, OneTimeMaterial) {
    let model = CoverModel::new(
        vec![vec![0], vec![1]],
        vec![1, 1],
        1,
        4,
        Duration::from_secs(1),
    )
    .unwrap();
    let material = OneTimeMaterial::from_preprovisioned(
        Zeroizing::new([7; 32]),
        [3; 12],
        Zeroizing::new(vec![0; model.pad_bytes()]),
    )
    .unwrap();
    (model, material)
}

fn bit() -> BitTrapsSession {
    let config = BitTrapsConfig::new(
        1,
        Duration::from_millis(10),
        Duration::from_millis(10),
        32,
        vec![(1, 1)],
    )
    .unwrap();
    BitTrapsSession::new(
        config,
        BitTrapsMaterial::from_preprovisioned(Zeroizing::new([9; 32])),
    )
    .unwrap()
    .with_research_export(None)
}

#[tokio::test]
async fn f35_cover_send_refuses_cpu_saturation_without_wire_prefix() {
    let (model, material) = cover();
    let mut wire = Vec::new();
    let result = TEST_OWNER
        .scope(Owner::new(1, 0), async {
            ControlRecord::new(model, material)
                .unwrap()
                .send(b"x", &mut StdRng::seed_from_u64(1), &mut wire)
                .await
        })
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert!(wire.is_empty());
}

#[tokio::test]
async fn f35_cover_receive_refuses_cpu_saturation_before_payload_release() {
    let (model, material) = cover();
    let mut wire = Vec::new();
    ControlRecord::new(model, material)
        .unwrap()
        .send(b"x", &mut StdRng::seed_from_u64(1), &mut wire)
        .await
        .unwrap();
    let (model, material) = cover();
    let result = TEST_OWNER
        .scope(Owner::new(1, 0), async {
            ControlRecord::new(model, material)
                .unwrap()
                .receive(&mut wire.as_slice())
                .await
        })
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[tokio::test]
async fn f35_actual_cover_entry_refuses_excess_public_work_before_encoding() {
    let model = CoverModel::new_general(
        (0..256).map(|n| vec![n as u8]).collect(),
        vec![1; 256],
        256,
        4096,
        Duration::from_millis(1),
    )
    .unwrap();
    let material = OneTimeMaterial::from_preprovisioned(
        Zeroizing::new([7; 32]),
        [3; 12],
        Zeroizing::new(vec![0; model.pad_bytes()]),
    )
    .unwrap();
    let mut wire = Vec::new();
    let error = ControlRecord::new(model, material)
        .unwrap()
        .send(b"x", &mut StdRng::seed_from_u64(1), &mut wire)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(wire.is_empty());
}

#[tokio::test(start_paused = true)]
async fn f35_bittraps_send_refuses_cpu_saturation_without_wire_prefix() {
    let mut wire = Vec::new();
    let result = TEST_OWNER
        .scope(
            Owner::new(1, 0),
            bit().send(
                tokio::io::empty(),
                &mut wire,
                Instant::now() + Duration::from_secs(1),
            ),
        )
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert!(wire.is_empty());
}

#[tokio::test(start_paused = true)]
async fn f35_bittraps_receive_refuses_cpu_saturation() {
    let mut wire = Vec::new();
    TEST_OWNER
        .scope(Owner::new(1, 4), async {
            bit()
                .send(
                    tokio::io::empty(),
                    &mut wire,
                    Instant::now() + Duration::from_secs(1),
                )
                .await
                .unwrap();
        })
        .await;
    let result = TEST_OWNER
        .scope(
            Owner::new(1, 0),
            bit().receive(wire.as_slice(), Instant::now() + Duration::from_secs(1)),
        )
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[tokio::test(start_paused = true)]
async fn f35_wait_and_finish_keep_original_deadline_and_release_on_drop() {
    let owner = Owner::new(1, 4);
    TEST_OWNER
        .scope(owner.clone(), async {
            let deadline = Instant::now() + Duration::from_millis(10);
            let active = admit(deadline, 1).await.unwrap();
            assert!(
                matches!(admit(deadline, 1).await, Err(e) if e.kind() == io::ErrorKind::TimedOut)
            );
            assert!(active.finish().is_err());
            assert_eq!(owner.active.available_permits(), 1);
            assert_eq!(owner.waiting.available_permits(), 4);
            assert!(cover_work(usize::MAX, 256, 256).is_err());
            assert!(cover_work(4096, 256, 256).is_err());
        })
        .await;
}
