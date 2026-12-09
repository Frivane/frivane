//! The four old members retain their bytes and digest until a floor successor
//! is explicitly selected. New invitations bind that successor for first redeem.
use crate::{
    device_bundle_profile, floor_invite, floor_profile,
    public_profile_file::{self, MEMBERS},
};
use aegis_core::secure_channel::{kx_floor::KxFloor, registry};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use serde_json::json;

fn fixture() -> (tempfile::TempDir, [Vec<u8>; 4], Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap().pem();
    let profile = serde_json::to_vec(&json!({"schema":"aegis_device_bundle_v3", "product_mode":"socks-only", "relay_server":"relay.test:443", "outer_server_name":"relay.test", "inner_server_name":"origin.test", "udp":false,
        "enrollment":{"protocol":"aegis-enrollment-v1", "authority_server":"authority.test:443", "outer_server_name":"front.test", "inner_server_name":"enroll.test", "automatic_renewal":true, "renewal_policy":"same-key-v1"}})).unwrap();
    let public = [
        profile,
        ca.as_bytes().to_vec(),
        ca.as_bytes().to_vec(),
        ca.as_bytes().to_vec(),
    ];
    for (name, bytes) in MEMBERS.iter().zip(&public) {
        std::fs::write(dir.path().join(name), bytes).unwrap();
    }
    let now = registry::unix_now().unwrap();
    let floor = KxFloor::sign(
        ca.as_bytes(),
        key.serialize_pem().as_bytes(),
        1,
        0,
        now - 60,
        now + 3600,
        now,
    )
    .unwrap();
    (dir, public, serde_json::to_vec(&floor).unwrap())
}

#[test]
fn floor_profile_old_members_and_old_digest_survive_without_sidecar() {
    let (dir, public, floor) = fixture();
    let base = public_profile_file::profile_digest_bytes(&public);
    assert_eq!(
        device_bundle_profile::load_snapshot(dir.path()).unwrap().1,
        base
    );
    let (_, old_schema) = (
        public[0].clone(),
        serde_json::from_slice::<serde_json::Value>(&public[0]).unwrap()["schema"].clone(),
    );
    std::fs::write(dir.path().join(floor_profile::FLOOR_FILE), &floor).unwrap();
    let successor = device_bundle_profile::load_snapshot(dir.path()).unwrap().1;
    assert_ne!(base, successor);
    assert_eq!(
        device_bundle_profile::profile_digest(dir.path()).unwrap(),
        successor
    );
    for (name, bytes) in MEMBERS.iter().zip(&public) {
        assert_eq!(std::fs::read(dir.path().join(name)).unwrap(), *bytes);
    }
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&public[0]).unwrap()["schema"],
        old_schema
    );
    std::fs::write(dir.path().join(floor_profile::FLOOR_FILE), b"{}").unwrap();
    assert!(device_bundle_profile::load_snapshot(dir.path()).is_err());
    std::fs::remove_file(dir.path().join(floor_profile::FLOOR_FILE)).unwrap();
    assert_eq!(
        device_bundle_profile::load_snapshot(dir.path()).unwrap().1,
        base
    );
}

#[test]
fn floor_invite_v2_requires_the_bound_sidecar_and_first_redeem_identity() {
    let (dir, public, floor) = fixture();
    let legacy = serde_json::to_vec(&json!({"bundle":{
        "bundle.json":std::str::from_utf8(&public[0]).unwrap(), "outer-ca.pem":std::str::from_utf8(&public[1]).unwrap(), "inner-ca.pem":std::str::from_utf8(&public[2]).unwrap(), "device-ca.pem":std::str::from_utf8(&public[3]).unwrap()},
        "device_id":"new-device", "invitation":"ab".repeat(32), "schema":"aegis_device_invite_v1"})).unwrap();
    let package = floor_invite::create(&legacy, &floor, registry::unix_now().unwrap()).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&package).unwrap();
    let successor = value["profile_sha256"].as_str().unwrap();
    let path = dir.path().join("device-v2.aegis-invite");
    assert!(floor_invite::token_if_v2(&package, &path, "new-device", successor).is_err());
    std::fs::write(dir.path().join(floor_profile::FLOOR_FILE), &floor).unwrap();
    assert_eq!(
        floor_invite::token_if_v2(&package, &path, "new-device", successor)
            .unwrap()
            .unwrap()
            .as_str(),
        "ab".repeat(32)
    );
    assert!(floor_invite::token_if_v2(&package, &path, "another-device", successor).is_err());
    assert!(floor_invite::token_if_v2(&package, &path, "new-device", &"ac".repeat(32)).is_err());
    assert!(
        floor_invite::token_if_v2(&legacy, &path, "new-device", successor)
            .unwrap()
            .is_none()
    );
    let mut extra = value.clone();
    extra["unexpected"] = true.into();
    assert!(floor_invite::token_if_v2(
        &serde_json::to_vec(&extra).unwrap(),
        &path,
        "new-device",
        successor
    )
    .is_err());
    std::fs::write(dir.path().join(floor_profile::FLOOR_FILE), b"{}").unwrap();
    assert!(floor_invite::token_if_v2(&package, &path, "new-device", successor).is_err());
}
