use super::policy::DAY_SECS;
use super::{secret, Error, GroupId, GroupPolicy, OwnerKey};
use crate::mldsa65::{Domain, Mldsa65KeyPair, SignaturePair};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;

const ED: &[u8] = b"AEGIS-OWNER-TEST-ED25519\0";
const PQ: &[u8] = b"AEGIS-OWNER-TEST-MLDSA65\0";

fn domains() -> (Domain<'static>, Domain<'static>) {
    (Domain::new(ED).unwrap(), Domain::new(PQ).unwrap())
}

#[test]
fn group_id_is_bound_to_both_public_halves() {
    let first = OwnerKey::generate().unwrap();
    let second = OwnerKey::generate().unwrap();
    let id = first.group_id().unwrap();
    assert_eq!(GroupId::parse(id.as_str()).unwrap(), id);
    assert_ne!(id, second.group_id().unwrap());
    let mut mixed = first.public().unwrap();
    mixed.mldsa65 = second.public().unwrap().mldsa65;
    assert_ne!(mixed.group_id(), id);
}

#[test]
fn group_id_parse_is_strict() {
    let bad = [
        String::new(),
        "AB".to_owned(),
        "A".repeat(64),
        "0".repeat(64),
        "a".repeat(63),
        "g".repeat(64),
    ];
    for text in &bad {
        assert_eq!(GroupId::parse(text), Err(Error::Format), "{text}");
    }
}

#[test]
fn signature_needs_both_halves_and_the_exact_message() {
    let key = OwnerKey::generate().unwrap();
    let public = key.public().unwrap();
    let (ed, pq) = domains();
    let signature = key.sign(ed, pq, b"facts").unwrap();
    signature.verify(&public, ed, pq, b"facts").unwrap();
    assert_eq!(
        signature.verify(&public, ed, pq, b"fact"),
        Err(Error::Crypto)
    );
    assert_eq!(
        signature.verify(&public, pq, ed, b"facts"),
        Err(Error::Crypto)
    );
    let mut broken = signature.clone();
    broken.mldsa65[0] ^= 1;
    assert_eq!(broken.verify(&public, ed, pq, b"facts"), Err(Error::Crypto));
    let mut broken = signature.clone();
    broken.ed25519[0] ^= 1;
    assert_eq!(broken.verify(&public, ed, pq, b"facts"), Err(Error::Crypto));
    let other = OwnerKey::generate().unwrap().public().unwrap();
    assert_eq!(
        signature.verify(&other, ed, pq, b"facts"),
        Err(Error::Crypto)
    );
}

#[test]
fn signature_matches_the_existing_dual_signature_rule() {
    let key = OwnerKey::generate().unwrap();
    let public = key.public().unwrap();
    let (ed, pq) = domains();
    let signature = key.sign(ed, pq, b"canonical").unwrap();
    SignaturePair::new(Some(&signature.ed25519), Some(signature.mldsa65.as_slice()))
        .unwrap()
        .verify(
            &public.ed25519,
            public.mldsa65.as_slice(),
            ed,
            pq,
            b"canonical",
        )
        .unwrap();
}

#[test]
fn fleet_directory_keys_import_in_pkcs8_v1_and_v2() {
    let random = SystemRandom::new();
    let v1 = Ed25519KeyPair::generate_pkcs8v1(&random).unwrap();
    let pq = Mldsa65KeyPair::generate().unwrap();
    let private = pq.private_key().unwrap();
    let from_v1 = OwnerKey::from_parts(v1.as_ref(), &private).unwrap();
    let v2 = from_v1.ed25519_pkcs8().to_vec();
    let from_v2 = OwnerKey::from_parts(&v2, &private).unwrap();
    assert_eq!(from_v1.public().unwrap(), from_v2.public().unwrap());
    assert_eq!(
        from_v1.public().unwrap().mldsa65.as_slice(),
        pq.public_key().unwrap().as_slice()
    );
    assert_eq!(
        OwnerKey::from_parts(b"junk", &private).err(),
        Some(Error::Format)
    );
    assert_eq!(
        OwnerKey::from_parts(&v2, &private[1..]).err(),
        Some(Error::Format)
    );
}

#[test]
fn debug_output_has_no_key_material() {
    let key = OwnerKey::generate().unwrap();
    let text = format!("{key:?}");
    assert_eq!(text, "OwnerKey([redacted])");
    let secret = hex::encode(key.ed25519_pkcs8());
    assert!(!format!("{:?}", key.public().unwrap()).contains(&secret));
}

#[test]
fn policy_lifetime_is_a_group_parameter_between_one_and_thirty_days() {
    assert_eq!(
        GroupPolicy::default().device_list_lifetime_secs(),
        30 * DAY_SECS
    );
    assert_eq!(GroupPolicy::new(DAY_SECS - 1), Err(Error::Policy));
    assert_eq!(GroupPolicy::new(30 * DAY_SECS + 1), Err(Error::Policy));
    let strict = GroupPolicy::new(DAY_SECS).unwrap();
    assert_eq!(strict.renew_after_secs(), DAY_SECS / 2);
    assert_eq!(strict.warn_before_secs(), DAY_SECS / 2);
    assert_eq!(GroupPolicy::default().warn_before_secs(), 7 * DAY_SECS);
    assert_eq!(GroupPolicy::default().renew_after_secs(), 15 * DAY_SECS);
}

#[test]
fn secret_encoding_round_trips_and_rejects_damage() {
    let key = OwnerKey::generate().unwrap();
    let policy = GroupPolicy::new(3 * DAY_SECS).unwrap();
    let bytes = secret::encode(&key, policy).unwrap();
    let (restored, restored_policy) = secret::decode(&bytes).unwrap();
    assert_eq!(restored.public().unwrap(), key.public().unwrap());
    assert_eq!(restored_policy, policy);
    assert!(secret::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(secret::decode(&longer).is_err());
    let mut magic = bytes.to_vec();
    magic[0] ^= 1;
    assert_eq!(secret::decode(&magic).err(), Some(Error::Format));
    let mut lifetime = bytes.to_vec();
    let at = b"AEGIS-OWNER-SECRET-V1\0".len();
    lifetime[at..at + 8].copy_from_slice(&1u64.to_be_bytes());
    assert_eq!(secret::decode(&lifetime).err(), Some(Error::Format));
}
