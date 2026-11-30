use super::*;

#[test]
fn ownserver_os08_unknown_and_zero_keys_cannot_be_release_authority() {
    assert!(require_release_key(&[0; 32]).is_err());
    let unknown = (1_u64..)
        .map(|number| {
            let mut public = [0; 32];
            public[..8].copy_from_slice(&number.to_le_bytes());
            public
        })
        .find(|public| !RELEASE_KEYS.iter().any(|key| key.public == *public))
        .unwrap();
    assert!(require_release_key(&unknown).is_err());
}

#[test]
fn ownserver_os08_environment_does_not_provision_a_release_key() {
    // Production authority is a compiled roster, not an environment lookup.
    assert!(release_authority::default_key(&[]).is_err());
    assert!(release_authority::gate(&[], &[0x42; 32], false).is_err());
    assert!(release_authority::validate(RELEASE_KEYS).is_ok());
    if RELEASE_KEYS.is_empty() {
        assert!(default_release_key().is_err());
        assert!(require_release_gate(&[0x42; 32]).is_err());
    } else {
        assert_eq!(default_release_key().unwrap(), RELEASE_KEYS[0].public);
    }
}

/// SHA-256 of the raw key the owner must see on his own screen before this pin is released.
const REVIEWED_FINGERPRINT: &str =
    "1b16de3ea75bb78aa15ab39ea0727194bf99d59cf1c721c45c9c57b41171e0fa";
/// Public halves of retired keys: the Android owner key of 12 November 2026 and
/// the laboratory key embedded in debug Android builds. Neither may come back.
const RETIRED_PUBLIC: [&str; 2] = [
    "920c6720403cc77e7881a83d5de05d74670629f03e7f47378153143b35487a32",
    "5b8ec1ec156bab7c9565dfb7ba9193621f2c099759842b1e21ba7e0e48a0d550",
];

#[test]
fn the_roster_is_exactly_the_one_reviewed_key() {
    assert_eq!(RELEASE_KEYS.len(), 1);
    let pinned = RELEASE_KEYS[0];
    assert_eq!(pinned.fingerprint, REVIEWED_FINGERPRINT);
    assert_eq!(key_id(&pinned.public), REVIEWED_FINGERPRINT);
    assert_eq!(default_release_key(), Ok(pinned.public));
    assert_eq!(require_release_key(&pinned.public), Ok(()));
    // A laboratory build never passes the release gate, not even with the pinned key.
    assert!(release_authority::gate(RELEASE_KEYS, &pinned.public, true).is_err());
    assert_eq!(
        require_release_gate(&pinned.public).is_err(),
        laboratory_keys_enabled()
    );
}

#[test]
fn retired_owner_laboratory_and_near_keys_are_refused() {
    for public in RETIRED_PUBLIC {
        let public: [u8; 32] = hex::decode(public).unwrap().try_into().unwrap();
        assert!(require_release_key(&public).is_err());
        assert!(release_authority::gate(RELEASE_KEYS, &public, false).is_err());
    }
    // One changed bit anywhere in the pinned key is a different key.
    for bit in 0..256 {
        let mut near = RELEASE_KEYS[0].public;
        near[bit / 8] ^= 1 << (bit % 8);
        assert!(require_release_key(&near).is_err());
    }
}

#[test]
fn a_foreign_signature_is_refused_by_the_real_roster() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let secret = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let foreign = Ed25519KeyPair::from_pkcs8(secret.as_ref()).unwrap();
    let foreign_public: [u8; 32] = foreign.public_key().as_ref().try_into().unwrap();
    // The package names its signer; it may name the foreign key or claim the pinned one.
    for named in [foreign_public, RELEASE_KEYS[0].public] {
        let value = manifest::ReleaseManifest {
            arch: "x86_64".into(),
            schema: manifest::SCHEMA.into(),
            installer_sha256: "ab".repeat(32),
            server_sha256: "cd".repeat(32),
            version: "TEST-ONLY foreign package identity".into(),
            registry_format: manifest::GUARDED_FORMAT.into(),
            build_number: 100,
            signing_key_id: key_id(&named),
        };
        let bytes = serde_json::to_vec(&value).unwrap();
        let signed = manifest::SignedManifest {
            signature_hex: hex::encode(foreign.sign(&manifest::message(&bytes)).as_ref()),
            manifest_hex: hex::encode(bytes),
            public_key_hex: hex::encode(named),
        };
        assert!(signed.verify_release_for_test(RELEASE_KEYS, false).is_err());
    }
}
