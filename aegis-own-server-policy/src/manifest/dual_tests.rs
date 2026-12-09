//! Только временные тестовые ключи в памяти, не ключи выпуска.
use super::*;
use crate::mldsa65::{Domain, Mldsa65KeyPair};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn test_keys() -> (Ed25519KeyPair, Mldsa65KeyPair) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    (
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
        Mldsa65KeyPair::generate().unwrap(),
    )
}

fn test_stamp(ed: &Ed25519KeyPair, pq: &Mldsa65KeyPair) -> SignedManifestV2 {
    let public: [u8; 32] = ed.public_key().as_ref().try_into().unwrap();
    let body = ReleaseManifest {
        arch: "aarch64".into(),
        installer_sha256: "ab".repeat(32),
        schema: SCHEMA.into(),
        server_sha256: "cd".repeat(32),
        version: "TEST-ONLY".into(),
        registry_format: GUARDED_FORMAT.into(),
        build_number: 100,
        signing_key_id: crate::key_id(&public),
    };
    let bytes = serde_json::to_vec(&body).unwrap();
    SignedManifestV2 {
        schema: DUAL_SCHEMA.into(),
        manifest_hex: hex::encode(&bytes),
        signature_hex: hex::encode(ed.sign(&dual_message(&bytes)).as_ref()),
        public_key_hex: hex::encode(public),
        mldsa65_signature_hex: hex::encode(
            pq.sign(Domain::new(MLDSA_DOMAIN).unwrap(), &bytes).unwrap(),
        ),
    }
}

#[test]
fn pq03_release_both_signatures_pins_and_legacy_cut() {
    let (ed, pq) = test_keys();
    let signed = test_stamp(&ed, &pq);
    let public = ed.public_key().as_ref().try_into().unwrap();
    let pq_public = pq.public_key().unwrap();
    let fingerprint = crate::key_id(&public);
    let keys = [crate::ReleaseKey {
        public,
        fingerprint: &fingerprint,
        mldsa65: Some(&pq_public),
    }];
    assert!(signed.verify_with_keys(&keys).is_ok());
    let legacy_bytes = hex::decode(&signed.manifest_hex).unwrap();
    let legacy = SignedManifest {
        manifest_hex: signed.manifest_hex.clone(),
        signature_hex: hex::encode(ed.sign(&message(&legacy_bytes)).as_ref()),
        public_key_hex: signed.public_key_hex.clone(),
    };
    assert!(legacy.verify_release_for_test(&keys, false).is_err());
    let legacy_keys = [crate::ReleaseKey {
        mldsa65: None,
        ..keys[0]
    }];
    assert!(legacy.verify_release_for_test(&legacy_keys, false).is_ok());
    assert!(signed.verify_with_keys(&legacy_keys).is_err());
    let (_, foreign_pq) = test_keys();
    let foreign_public = foreign_pq.public_key().unwrap();
    assert!(signed
        .verify_with_keys(&[crate::ReleaseKey {
            mldsa65: Some(&foreign_public),
            ..keys[0]
        }])
        .is_err());
    let (foreign_ed, _) = test_keys();
    let foreign_ed_public = foreign_ed.public_key().as_ref().try_into().unwrap();
    let foreign_id = crate::key_id(&foreign_ed_public);
    assert!(signed
        .verify_with_keys(&[crate::ReleaseKey {
            public: foreign_ed_public,
            fingerprint: &foreign_id,
            ..keys[0]
        }])
        .is_err());
}

#[test]
fn pq03_release_missing_tampered_cross_domain_and_size_refusals() {
    let (ed, pq) = test_keys();
    let signed = test_stamp(&ed, &pq);
    let public = ed.public_key().as_ref().try_into().unwrap();
    let pq_public = pq.public_key().unwrap();
    let fingerprint = crate::key_id(&public);
    let keys = [crate::ReleaseKey {
        public,
        fingerprint: &fingerprint,
        mldsa65: Some(&pq_public),
    }];
    let legacy_bytes = hex::decode(&signed.manifest_hex).unwrap();
    let legacy = SignedManifest {
        manifest_hex: signed.manifest_hex.clone(),
        signature_hex: hex::encode(ed.sign(&message(&legacy_bytes)).as_ref()),
        public_key_hex: signed.public_key_hex.clone(),
    };
    for field in [
        "signature_hex",
        "mldsa65_signature_hex",
        "manifest_hex",
        "schema",
    ] {
        let mut value = serde_json::to_value(&signed).unwrap();
        value[field] = serde_json::Value::String(if field == "schema" {
            "v1".into()
        } else {
            "00".repeat(value[field].as_str().unwrap().len() / 2)
        });
        let changed: SignedManifestV2 = serde_json::from_value(value).unwrap();
        assert!(changed.verify_with_keys(&keys).is_err(), "{field}");
    }
    for field in ["signature_hex", "mldsa65_signature_hex"] {
        let mut value = serde_json::to_value(&signed).unwrap();
        value.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<SignedReleaseManifest>(value).is_err());
    }
    let mut changed = signed.clone();
    changed.manifest_hex = "00".repeat(4097);
    assert!(changed.verify_with_keys(&keys).is_err());
    for length in [0, 6616, 6620, 4840, 9254] {
        changed = signed.clone();
        changed.mldsa65_signature_hex = "0".repeat(length);
        assert!(changed.verify_with_keys(&keys).is_err());
    }
    let mut changed = signed.clone();
    changed.mldsa65_signature_hex = hex::encode(
        pq.sign(
            Domain::new(b"AEGIS-TOPOLOGY-MLDSA65-V1\0").unwrap(),
            &legacy_bytes,
        )
        .unwrap(),
    );
    assert!(changed.verify_with_keys(&keys).is_err());
    let json = serde_json::to_vec(&signed).unwrap();
    let decoded: SignedReleaseManifest = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        decoded.manifest_sha256().unwrap(),
        legacy.manifest_sha256().unwrap()
    );
}

#[test]
fn pq03_release_exact_manifest_bound_and_stripped_schema() {
    let (ed, pq) = test_keys();
    let mut stamp = test_stamp(&ed, &pq);
    let public = ed.public_key().as_ref().try_into().unwrap();
    let fingerprint = crate::key_id(&public);
    let pq_public = pq.public_key().unwrap();
    let key = crate::ReleaseKey {
        public,
        fingerprint: &fingerprint,
        mldsa65: Some(&pq_public),
    };
    let mut bytes = hex::decode(&stamp.manifest_hex).unwrap();
    bytes.resize(4096, b' ');
    stamp.manifest_hex = hex::encode(&bytes);
    stamp.signature_hex = hex::encode(ed.sign(&dual_message(&bytes)).as_ref());
    stamp.mldsa65_signature_hex =
        hex::encode(pq.sign(Domain::new(MLDSA_DOMAIN).unwrap(), &bytes).unwrap());
    assert!(stamp.verify_with_keys(&[key]).is_ok());
    assert!(serde_json::to_vec(&stamp).unwrap().len() <= 16384);
    let stripped = SignedManifest {
        manifest_hex: stamp.manifest_hex,
        signature_hex: stamp.signature_hex,
        public_key_hex: stamp.public_key_hex,
    };
    let classical = crate::ReleaseKey {
        mldsa65: None,
        ..key
    };
    assert!(stripped
        .verify_release_for_test(&[classical], false)
        .is_err());
    let other = test_keys().0;
    let other_public = other.public_key().as_ref().try_into().unwrap();
    let other_id = crate::key_id(&other_public);
    let other_key = crate::ReleaseKey {
        public: other_public,
        fingerprint: &other_id,
        mldsa65: None,
    };
    let other_stamp = test_stamp(&other, &pq);
    let bytes = hex::decode(&other_stamp.manifest_hex).unwrap();
    let legacy = SignedManifest {
        manifest_hex: other_stamp.manifest_hex,
        signature_hex: hex::encode(other.sign(&message(&bytes)).as_ref()),
        public_key_hex: other_stamp.public_key_hex,
    };
    assert!(legacy.verify_release_for_test(&[other_key], false).is_ok());
    assert!(legacy
        .verify_release_for_test(&[other_key, key], false)
        .is_err());
}
