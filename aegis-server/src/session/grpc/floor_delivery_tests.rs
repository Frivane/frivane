//! The real request dispatcher serves a floor only after device TLS and a
//! current dynamic lease. Static pins alone cannot fetch the publication.
use super::*;
use aegis_core::secure_channel::{
    ca_transition::ProfileTransition,
    kx_floor::KxFloor,
    kx_floor_delivery::{self, Delivery},
    kx_floor_paths::FloorPaths,
    policy_ack, registry,
};

fn published_fixture() -> (Fixture, Vec<u8>, String) {
    let mut f = fixture(true);
    let now = registry::unix_now().unwrap();
    let ca = std::fs::read(f._dir.path().join("ca.pem")).unwrap();
    let key = std::fs::read(f._dir.path().join("ca.key")).unwrap();
    let base = "ab".repeat(32);
    let floor = KxFloor::sign(&ca, &key, 1, 0, now - 60, now + 3600, now).unwrap();
    let successor = kx_floor_delivery::profile_digest(&base, &floor).unwrap();
    let delivery = Delivery {
        schema: "aegis_inner_kx_floor_delivery_v1".into(),
        base_profile_sha256: base.clone(),
        floor,
        transition: ProfileTransition::sign(
            &ca,
            &key,
            &base,
            &successor,
            now - 60,
            now + 3600,
            now,
        )
        .unwrap(),
    };
    let candidate = f._dir.path().join("candidate");
    std::fs::create_dir(&candidate).unwrap();
    let mut paths = FloorPaths {
        document: f._dir.path().join("active.json"),
        state: f._dir.path().join("floor-mark.json"),
    };
    delivery
        .stage(&paths, &candidate, &ca, &base, &base, now)
        .unwrap();
    paths.document = candidate.join("inner-kx-floor.json");
    f.server_settings.kx_floor = Some(paths);
    f.server = Server::load(&f.server_settings).unwrap();
    (f, ca, base)
}

#[tokio::test]
async fn floor_delivery_real_dispatch_requires_live_lease_and_returns_bound_message() {
    let (mut f, ca, base) = published_fixture();
    let limiter = RateLimiter::new(10, 300, true);
    let client = f.client.clone();
    assert!(exchange(
        context(&f, &limiter, "127.0.0.1:443"),
        None,
        |carrier| async move {
            let mut inner = client.connect(carrier).await.unwrap();
            let request = policy_ack::PolicyAckRequest::floor();
            policy_ack::write_request(&mut inner, &request)
                .await
                .unwrap();
            assert!(kx_floor_delivery::read_response(&mut inner, &request.nonce)
                .await
                .is_err());
        }
    )
    .await
    .is_err());
    let now = registry::unix_now().unwrap();
    let path = f._dir.path().join("registry.json");
    let mut snapshot = registry::DeviceRegistry::new(now, 900).unwrap();
    snapshot.devices.push(registry::DeviceRecord {
        device_id: "test-device".into(),
        certificate_sha256: f.server_settings.allowed_client_sha256[0].clone(),
        not_after_unix_secs: now + 600,
        revoked: false,
    });
    publish_fresh_reader_fixture(&path, &snapshot).unwrap();
    f.server_settings.allowed_client_sha256.clear();
    f.server_settings.device_registry = Some(path);
    f.server = Server::load(&f.server_settings).unwrap();
    let _watcher = f.server.start_registry_watcher().unwrap();
    let client = f.client.clone();
    exchange(
        context(&f, &limiter, "127.0.0.1:443"),
        None,
        |carrier| async move {
            let mut inner = client.connect(carrier).await.unwrap();
            let request = policy_ack::PolicyAckRequest::floor();
            policy_ack::write_request(&mut inner, &request)
                .await
                .unwrap();
            let delivery = kx_floor_delivery::read_response(&mut inner, &request.nonce)
                .await
                .unwrap();
            assert!(delivery
                .verify(&ca, &base, &base, registry::unix_now().unwrap())
                .is_ok());
            assert_eq!(inner.read(&mut [0; 1]).await.unwrap(), 0);
        },
    )
    .await
    .unwrap();
}
