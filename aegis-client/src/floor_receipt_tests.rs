//! Delivery alone cannot replace a protected profile pin. The ordinary
//! authenticated renewal receipt admits the floor-bearing successor.
use super::*;
use aegis_core::secure_channel::{
    ca_transition::ProfileTransition,
    kx_floor::KxFloor,
    kx_floor_delivery::{self, Delivery},
    kx_floor_paths::FloorPaths,
};

#[test]
fn floor_profile_successor_waits_for_the_existing_renewal_receipt() {
    let f = Fixture::new();
    let old = f.public_bundle();
    let base = String::from_utf8(f.bytes(PROFILE)).unwrap();
    f.ready();
    let candidate = f._temp.path().join("candidate");
    fs::create_dir(&candidate).unwrap();
    for name in aegis_client::public_profile_file::MEMBERS {
        fs::copy(old.join(name), candidate.join(name)).unwrap();
    }
    let floor = KxFloor::sign(
        f.ca.as_bytes(),
        f.ca_key.as_bytes(),
        2,
        0,
        f.now - 1,
        f.now + 3600,
        f.now,
    )
    .unwrap();
    let successor = kx_floor_delivery::profile_digest(&base, &floor).unwrap();
    let transition = ProfileTransition::sign(
        f.ca.as_bytes(),
        f.ca_key.as_bytes(),
        &base,
        &successor,
        f.now - 1,
        f.now + 3600,
        f.now,
    )
    .unwrap();
    let delivery = Delivery {
        schema: "aegis_inner_kx_floor_delivery_v1".into(),
        base_profile_sha256: base.clone(),
        floor,
        transition: transition.clone(),
    };
    let paths = FloorPaths {
        document: old.join("inner-kx-floor.json"),
        state: f.args.identity_dir.join("floor-mark.json"),
    };
    delivery
        .stage(&paths, &candidate, f.ca.as_bytes(), &base, &base, f.now)
        .unwrap();
    assert_eq!(f.bytes(PROFILE), base.as_bytes());
    assert!(!paths.state.exists());
    assert!(
        aegis_client::device_bundle_profile::online::OnlineProfile::load(
            &candidate,
            &f.args.identity_dir
        )
        .is_err()
    );
    assert!(
        aegis_client::device_bundle_profile::online::OnlineProfile::load(
            &old,
            &f.args.identity_dir
        )
        .is_ok()
    );
    let pending = f.begin(Operation::Renew, f.now + 60);
    let receipt = f.receipt(&pending, f.now + 60);
    accept_signed_profile_transition_for_bundle(
        &f.args.identity_dir,
        &receipt,
        &transition,
        &candidate,
        None,
        f.now + 60,
    )
    .unwrap();
    assert_eq!(f.bytes(PROFILE), successor.as_bytes());
    assert!(
        aegis_client::device_bundle_profile::online::OnlineProfile::load(
            &candidate,
            &f.args.identity_dir
        )
        .is_ok()
    );
    assert!(
        aegis_client::device_bundle_profile::online::OnlineProfile::load(
            &old,
            &f.args.identity_dir
        )
        .is_err()
    );
    assert_eq!(
        aegis_client::device_bundle_profile::profile_digest(&old).unwrap(),
        base
    );
}

#[test]
fn floor_invite_first_redeem_rejects_two_trailing_newlines() {
    use aegis_client::{floor_invite, public_profile_file::MEMBERS};
    let f = Fixture::new();
    let bundle = f.public_bundle();
    let members: std::collections::BTreeMap<_, _> = MEMBERS
        .iter()
        .map(|name| (*name, fs::read_to_string(bundle.join(name)).unwrap()))
        .collect();
    let legacy = serde_json::to_vec(&serde_json::json!({"bundle":members, "device_id":f.args.device_id, "invitation":"ab".repeat(32), "schema":"aegis_device_invite_v1"})).unwrap();
    let floor = KxFloor::sign(
        f.ca.as_bytes(),
        f.ca_key.as_bytes(),
        1,
        0,
        f.now - 1,
        f.now + 3600,
        f.now,
    )
    .unwrap();
    let floor = serde_json::to_vec(&floor).unwrap();
    let package = floor_invite::create(&legacy, &floor, f.now).unwrap();
    let metadata: serde_json::Value = serde_json::from_slice(&package).unwrap();
    let digest = metadata["profile_sha256"].as_str().unwrap();
    let path = f._temp.path().join("invite-v2");
    enrollment::write_private_new(&f._temp.path().join("inner-kx-floor.json"), &floor).unwrap();
    let mut bytes = package.to_vec();
    bytes.push(b'\n');
    enrollment::write_private_new(&path, &bytes).unwrap();
    assert!(token_input(&path, Some((&f.args.device_id, digest))).is_ok());
    bytes.push(b'\n');
    fs::write(&path, bytes).unwrap();
    assert!(token_input(&path, Some((&f.args.device_id, digest))).is_err());
}
