use super::*;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

fn ca(algorithm: &'static rcgen::SignatureAlgorithm) -> (String, String) {
    let key = KeyPair::generate_for(algorithm).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
}

const NOW: u64 = 1_800_000_000;

fn signed(ca: &str, key: &str, revision: u64, minimum: u8) -> KxFloor {
    KxFloor::sign(
        ca.as_bytes(),
        key.as_bytes(),
        revision,
        minimum,
        NOW,
        NOW + 100,
        NOW,
    )
    .unwrap()
}

fn json(statement: &KxFloor) -> Vec<u8> {
    serde_json::to_vec(statement).unwrap()
}

#[test]
fn floor_both_ca_algorithms_roundtrip_and_bind_every_signed_field() {
    for algorithm in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P256_SHA256] {
        let (ca, key) = ca(algorithm);
        let floor = signed(&ca, &key, 1, 0);
        assert_eq!(KxFloor::parse(&json(&floor)).unwrap(), floor);
        floor.verify(ca.as_bytes(), NOW).unwrap();
        let mut changes = vec![floor.clone(); 8];
        changes[0].version = 2;
        changes[1].revision += 1;
        changes[2].minimum = 1;
        changes[3].not_before_unix_secs -= 1;
        changes[4].not_after_unix_secs += 1;
        changes[5].ca_sha256 = "11".repeat(32);
        changes[6].schema.push('x');
        changes[7].signature = "00".repeat(64);
        for changed in changes {
            assert!(changed.verify(ca.as_bytes(), NOW).is_err());
        }
        // Domain, widths and order are a wire contract, independent of JSON.
        let mut expected = b"AEGIS-INNER-KX-FLOOR-V1\0".to_vec();
        expected.push(1);
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.push(0);
        expected.extend_from_slice(&NOW.to_be_bytes());
        expected.extend_from_slice(&(NOW + 100).to_be_bytes());
        expected.extend_from_slice(&hex::decode(&floor.ca_sha256).unwrap());
        assert_eq!(floor.transcript().unwrap(), expected);
    }
}

#[test]
fn floor_strict_json_unsigned_unknown_duplicate_trailing_and_size_rejected() {
    let (ca, key) = ca(&rcgen::PKCS_ED25519);
    let floor = signed(&ca, &key, 1, 1);
    let mut object = serde_json::to_value(&floor).unwrap();
    object.as_object_mut().unwrap().remove("signature");
    assert!(KxFloor::parse(&serde_json::to_vec(&object).unwrap()).is_err());
    object = serde_json::to_value(&floor).unwrap();
    object["extra"] = true.into();
    assert!(KxFloor::parse(&serde_json::to_vec(&object).unwrap()).is_err());
    let encoded = String::from_utf8(json(&floor)).unwrap();
    for bytes in [
        format!("{encoded}0"),
        format!("{encoded}{{}}"),
        encoded.replacen('{', "{\"version\":1,", 1),
    ] {
        assert!(KxFloor::parse(bytes.as_bytes()).is_err());
    }
    assert!(KxFloor::parse(&vec![b' '; MAX_DOCUMENT_BYTES + 1]).is_err());
    for (revision, minimum) in [(0, 0), (1, 2)] {
        assert!(KxFloor::sign(
            ca.as_bytes(),
            key.as_bytes(),
            revision,
            minimum,
            NOW,
            NOW + 1,
            NOW
        )
        .is_err());
    }
}

#[test]
fn floor_foreign_ca_fleet_key_and_signature_shapes_rejected() {
    let (pinned, key) = ca(&rcgen::PKCS_ED25519);
    let (other, other_key) = ca(&rcgen::PKCS_ED25519);
    let floor = signed(&pinned, &key, 1, 1);
    assert!(floor.verify(other.as_bytes(), NOW).is_err());
    assert!(KxFloor::sign(
        pinned.as_bytes(),
        other_key.as_bytes(),
        1,
        1,
        NOW,
        NOW + 1,
        NOW
    )
    .is_err());
    let mut foreign = signed(&other, &other_key, 1, 0);
    foreign.ca_sha256 = floor.ca_sha256.clone();
    assert!(foreign.verify(pinned.as_bytes(), NOW).is_err());
    let (unsupported, unsupported_key) = ca(&rcgen::PKCS_ECDSA_P384_SHA384);
    assert!(KxFloor::sign(
        unsupported.as_bytes(),
        unsupported_key.as_bytes(),
        1,
        0,
        NOW,
        NOW + 1,
        NOW
    )
    .is_err());
    for signature in [
        String::new(),
        "11".repeat(7),
        "11".repeat(63),
        "11".repeat(65),
        "11".repeat(73),
        "A1".repeat(64),
        "1".repeat(127),
    ] {
        let mut changed = floor.clone();
        changed.signature = signature;
        assert!(changed.verify(pinned.as_bytes(), NOW).is_err());
    }
}

#[test]
fn floor_memory_rejects_downgrade_equivocation_and_expiry_allows_higher_rollback() {
    let (ca, key) = ca(&rcgen::PKCS_ECDSA_P256_SHA256);
    let strict = signed(&ca, &key, 2, 1);
    let mut memory = RevisionMemory::default();
    assert_eq!(
        memory.accept(&json(&strict), ca.as_bytes(), NOW).unwrap(),
        1
    );
    for next in [signed(&ca, &key, 1, 0), signed(&ca, &key, 2, 0)] {
        assert!(memory.accept(&json(&next), ca.as_bytes(), NOW).is_err());
    }
    assert!(memory.accept(b"{}", ca.as_bytes(), NOW).is_err());
    assert!(strict.verify(ca.as_bytes(), NOW - 1).is_err());
    assert_eq!(
        memory
            .accept(&json(&strict), ca.as_bytes(), NOW - 1)
            .unwrap(),
        1
    );
    assert_eq!(
        memory.accept(&json(&strict), ca.as_bytes(), NOW).unwrap(),
        1
    );
    assert_eq!(
        memory
            .accept(&json(&signed(&ca, &key, 3, 0)), ca.as_bytes(), NOW)
            .unwrap(),
        0
    );
    assert!(memory.accept(&json(&strict), ca.as_bytes(), NOW).is_err());
}

#[test]
fn floor_expiry_cannot_be_undone_by_wall_clock_rollback() {
    let (ca, key) = ca(&rcgen::PKCS_ED25519);
    let strict = signed(&ca, &key, 1, 1);
    let mut memory = RevisionMemory::default();
    memory.accept(&json(&strict), ca.as_bytes(), NOW).unwrap();
    assert!(memory
        .accept(&json(&strict), ca.as_bytes(), NOW + 100)
        .is_err());
    assert!(memory.accept(&json(&strict), ca.as_bytes(), NOW).is_err());
    let rollback = KxFloor::sign(
        ca.as_bytes(),
        key.as_bytes(),
        2,
        0,
        NOW + 100,
        NOW + 200,
        NOW + 100,
    )
    .unwrap();
    assert_eq!(
        memory
            .accept(&json(&rollback), ca.as_bytes(), NOW + 100)
            .unwrap(),
        0
    );
}

#[test]
fn floor_r2_clock_crossing_uses_previous_zero_then_latches_one() {
    let (ca, key) = ca(&rcgen::PKCS_ED25519);
    let zero = signed(&ca, &key, 1, 0);
    let future = KxFloor::sign(
        ca.as_bytes(),
        key.as_bytes(),
        2,
        1,
        NOW + 10,
        NOW + 90,
        NOW + 10,
    )
    .unwrap();
    let mut memory = RevisionMemory::default();
    assert_eq!(memory.accept(&json(&zero), ca.as_bytes(), NOW).unwrap(), 0);
    assert_eq!(
        memory
            .accept(&json(&future), ca.as_bytes(), NOW + 1)
            .unwrap(),
        0,
        "accepted zero must carry the staging interval"
    );
    assert_eq!(
        memory
            .accept(&json(&future), ca.as_bytes(), NOW + 10)
            .unwrap(),
        1
    );
    assert_eq!(
        memory
            .accept(&json(&future), ca.as_bytes(), NOW + 1)
            .unwrap(),
        1,
        "clock rollback must not reopen X25519"
    );
    assert!(memory
        .accept(&json(&future), ca.as_bytes(), NOW + 90)
        .is_err());
    assert!(memory
        .accept(&json(&future), ca.as_bytes(), NOW + 1)
        .is_err());
    assert!(
        RevisionMemory::default()
            .accept(&json(&future), ca.as_bytes(), NOW)
            .is_err(),
        "future first document must not act like an unset path"
    );
}
