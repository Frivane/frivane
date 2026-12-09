//! Opt-in delivery must not change existing target or acknowledgement frames.
use super::super::policy_ack::{self, ChannelRequest};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn floor_delivery_request_is_admitted_only_as_targetless_control() {
    let (mut client, mut relay) = tokio::io::duplex(2048);
    let bytes = format!(
        r#"{{"version":1,"operation":"inner_kx_floor","nonce":"{}"}}"#,
        "ab".repeat(32)
    );
    client.write_u16(bytes.len() as u16).await.unwrap();
    client.write_all(bytes.as_bytes()).await.unwrap();
    let request = policy_ack::read_request(&mut relay).await;
    assert!(
        matches!(request, Ok(ChannelRequest::PolicyAck(_))),
        "floor request must be recognized without opening a target"
    );
}

use super::super::{
    ca_transition::ProfileTransition,
    kx_floor_delivery::{self, Delivery},
    kx_floor_fixture::Fixture,
    kx_floor_paths::FloorPaths,
};

fn publication(f: &Fixture, revision: u64, minimum: u8, before: u64, current: &str) -> Delivery {
    let floor = super::KxFloor::sign(
        f.ca.as_bytes(),
        f.key.as_bytes(),
        revision,
        minimum,
        before,
        f.now + 3600,
        before,
    )
    .unwrap();
    let base = "ab".repeat(32);
    let successor = kx_floor_delivery::profile_digest(&base, &floor).unwrap();
    let transition = ProfileTransition::sign(
        f.ca.as_bytes(),
        f.key.as_bytes(),
        current,
        &successor,
        f.now - 1,
        f.now + 3600,
        f.now,
    )
    .unwrap();
    Delivery {
        schema: "aegis_inner_kx_floor_delivery_v1".into(),
        base_profile_sha256: base,
        floor,
        transition,
    }
}

#[test]
fn floor_delivery_stages_successor_without_changing_active_admission_or_mark() {
    let f = Fixture::new();
    let paths = FloorPaths {
        document: f.floor(1, 0),
        state: f.dir.path().join("durable-mark"),
    };
    assert_eq!(
        super::store::minimum_at(&paths, f.ca.as_bytes(), f.now).unwrap(),
        0
    );
    let mark = std::fs::read(&paths.state).unwrap();
    let active = std::fs::read(&paths.document).unwrap();
    let candidate = tempfile::tempdir().unwrap();
    let base = "ab".repeat(32);
    let delivery = publication(&f, 2, 1, f.now + 60, &base);
    let successor = delivery
        .stage(
            &paths,
            candidate.path(),
            f.ca.as_bytes(),
            &base,
            &base,
            f.now,
        )
        .unwrap();
    assert_ne!(base, successor);
    assert_eq!(mark, std::fs::read(&paths.state).unwrap());
    assert_eq!(active, std::fs::read(&paths.document).unwrap());
    assert_eq!(
        super::store::minimum_at(&paths, f.ca.as_bytes(), f.now).unwrap(),
        0
    );
    let next = FloorPaths {
        document: candidate.path().join("inner-kx-floor.json"),
        state: paths.state.clone(),
    };
    let stored = kx_floor_delivery::read_stored(&next, f.ca.as_bytes(), f.now).unwrap();
    assert_eq!(Delivery::parse(&stored).unwrap().floor, delivery.floor);
    // Only the explicit selection of the accepted successor observes its floor.
    assert_eq!(
        super::store::minimum_at(&next, f.ca.as_bytes(), f.now).unwrap(),
        0
    );
    assert_eq!(
        super::store::minimum_at(&next, f.ca.as_bytes(), f.now + 60).unwrap(),
        1
    );
    assert!(publication(&f, 1, 0, f.now, &base)
        .stage(
            &paths,
            candidate.path(),
            f.ca.as_bytes(),
            &base,
            &base,
            f.now
        )
        .is_err());
}

#[test]
fn floor_delivery_rejects_wrong_binding_and_active_destination_before_mutation() {
    let f = Fixture::new();
    let paths = FloorPaths {
        document: f.floor(1, 0),
        state: f.dir.path().join("durable-mark"),
    };
    assert_eq!(
        super::store::minimum_at(&paths, f.ca.as_bytes(), f.now).unwrap(),
        0
    );
    let mark = std::fs::read(&paths.state).unwrap();
    let active = std::fs::read(&paths.document).unwrap();
    let base = "ab".repeat(32);
    let candidate = tempfile::tempdir().unwrap();
    let mut delivery = publication(&f, 2, 1, f.now, &base);
    assert!(delivery
        .stage(&paths, f.dir.path(), f.ca.as_bytes(), &base, &base, f.now)
        .is_err());
    assert!(delivery
        .stage(
            &paths,
            candidate.path(),
            f.ca.as_bytes(),
            &base,
            &"ac".repeat(32),
            f.now
        )
        .is_err());
    delivery.floor.minimum = 0;
    assert!(delivery
        .stage(
            &paths,
            candidate.path(),
            f.ca.as_bytes(),
            &base,
            &base,
            f.now
        )
        .is_err());
    assert_eq!(mark, std::fs::read(&paths.state).unwrap());
    assert_eq!(active, std::fs::read(&paths.document).unwrap());
    assert_eq!(std::fs::read_dir(candidate.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn floor_delivery_response_checks_nonce_and_bounds() {
    let f = Fixture::new();
    let bytes = serde_json::to_vec(&publication(&f, 1, 0, f.now, &"ab".repeat(32))).unwrap();
    for (sent, received, valid) in [("ab", "ab", true), ("ab", "ac", false)] {
        let (mut client, mut relay) = tokio::io::duplex(32 * 1024);
        let sent = sent.repeat(32);
        let received = received.repeat(32);
        kx_floor_delivery::write_response(&mut relay, &sent, &bytes)
            .await
            .unwrap();
        assert_eq!(
            kx_floor_delivery::read_response(&mut client, &received)
                .await
                .is_ok(),
            valid
        );
    }
    let (mut client, mut relay) = tokio::io::duplex(32);
    relay.write_u32(u32::MAX).await.unwrap();
    assert!(
        kx_floor_delivery::read_response(&mut client, &"ab".repeat(32))
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn floor_delivery_stages_from_a_root_owned_read_only_active_directory() {
    let f = Fixture::new();
    let mut paths = FloorPaths {
        document: f.floor(1, 0),
        state: f.dir.path().join("durable-mark"),
    };
    assert_eq!(
        super::store::minimum_at(&paths, f.ca.as_bytes(), f.now).unwrap(),
        0
    );
    let mark = std::fs::read(&paths.state).unwrap();
    // Staging validates the retained mark, but never writes the active document.
    // Root-owned read-only profile directories must remain usable by services.
    paths.document = std::path::PathBuf::from("/inner-kx-floor-read-only-profile.json");
    let candidate = tempfile::tempdir().unwrap();
    let base = "ab".repeat(32);
    publication(&f, 2, 0, f.now, &base)
        .stage(
            &paths,
            candidate.path(),
            f.ca.as_bytes(),
            &base,
            &base,
            f.now,
        )
        .unwrap();
    assert_eq!(mark, std::fs::read(&paths.state).unwrap());
    assert!(candidate.path().join("inner-kx-floor.json").is_file());
}
