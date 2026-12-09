//! Provenance: ephemeral ring::SystemRandom Ed25519 pairs, test process memory
//! only. No owner/release key, fixed seed, private file or production roster edit.
use super::*;
use crate::manifest::{self, ReleaseManifest, SignedManifest};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn test_pair() -> Ed25519KeyPair {
    let bytes = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap()
}

fn public(pair: &Ed25519KeyPair) -> [u8; 32] {
    pair.public_key().as_ref().try_into().unwrap()
}

fn stamp(pair: &Ed25519KeyPair) -> SignedManifest {
    let value = ReleaseManifest {
        arch: "x86_64".into(),
        schema: manifest::SCHEMA.into(),
        installer_sha256: "ab".repeat(32),
        server_sha256: "cd".repeat(32),
        version: "TEST-ONLY ephemeral package identity".into(),
        registry_format: manifest::GUARDED_FORMAT.into(),
        build_number: 100,
        signing_key_id: key_id(&public(pair)),
    };
    let bytes = serde_json::to_vec(&value).unwrap();
    SignedManifest {
        signature_hex: hex::encode(pair.sign(&manifest::message(&bytes)).as_ref()),
        manifest_hex: hex::encode(bytes),
        public_key_hex: hex::encode(public(pair)),
    }
}

#[test]
fn empty_roster_keeps_release_signing_closed() {
    let pair = test_pair();
    assert!(default_key(&[]).is_err());
    assert!(stamp(&pair).verify_release_for_test(&[], false).is_err());
}

#[test]
fn pinned_x_accepts_only_x_signed_package_identity() {
    let x = test_pair();
    // Y is an independently generated TEST-ONLY lab/unapproved key, not in X's roster.
    let y = test_pair();
    let id = key_id(&public(&x));
    let keys = [ReleaseKey {
        mldsa65: None,
        public: public(&x),
        fingerprint: &id,
    }];
    assert_eq!(default_key(&keys).unwrap(), public(&x));
    assert_eq!(
        stamp(&x)
            .verify_release_for_test(&keys, false)
            .unwrap()
            .build_number,
        100
    );
    let id_y = key_id(&public(&y));
    let y_keys = [ReleaseKey {
        mldsa65: None,
        public: public(&y),
        fingerprint: &id_y,
    }];
    assert!(stamp(&y).verify_release_for_test(&y_keys, false).is_ok());
    assert!(stamp(&y).verify_release_for_test(&keys, false).is_err());
    let mut forged = stamp(&y);
    forged.public_key_hex = hex::encode(public(&x));
    assert!(forged.verify_release_for_test(&keys, false).is_err());
}

#[test]
fn laboratory_build_refuses_even_a_pinned_x_and_a_valid_signature() {
    let x = test_pair();
    let id = key_id(&public(&x));
    let keys = [ReleaseKey {
        mldsa65: None,
        public: public(&x),
        fingerprint: &id,
    }];
    let signed = stamp(&x);
    assert!(signed.verify_release_for_test(&keys, false).is_ok());
    assert_eq!(
        signed.verify_release_for_test(&keys, true).unwrap_err(),
        "laboratory build cannot pass own-server release gate"
    );
}

#[test]
fn wrong_fingerprint_zero_and_duplicate_rosters_fail_closed() {
    let x = public(&test_pair());
    let id = key_id(&x);
    let valid = ReleaseKey {
        mldsa65: None,
        public: x,
        fingerprint: &id,
    };
    assert!(require_key(
        &[ReleaseKey {
            mldsa65: None,
            public: x,
            fingerprint: "wrong"
        }],
        &x
    )
    .is_err());
    assert!(default_key(&[valid, valid]).is_err());
    let zero_id = key_id(&[0; 32]);
    assert!(default_key(&[ReleaseKey {
        mldsa65: None,
        public: [0; 32],
        fingerprint: &zero_id
    }])
    .is_err());
}

#[test]
fn rotation_new_first_and_removal_rejects_old_identity() {
    let old = test_pair();
    let new = test_pair();
    let old_id = key_id(&public(&old));
    let new_id = key_id(&public(&new));
    let old_key = ReleaseKey {
        mldsa65: None,
        public: public(&old),
        fingerprint: &old_id,
    };
    let new_key = ReleaseKey {
        mldsa65: None,
        public: public(&new),
        fingerprint: &new_id,
    };
    assert_eq!(default_key(&[new_key, old_key]).unwrap(), public(&new));
    assert!(stamp(&old)
        .verify_release_for_test(&[new_key, old_key], false)
        .is_ok());
    assert!(stamp(&old)
        .verify_release_for_test(&[new_key], false)
        .is_err());
    assert!(stamp(&new)
        .verify_release_for_test(&[new_key], false)
        .is_ok());
}
