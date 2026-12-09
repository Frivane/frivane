//! Только независимо созданные временные тестовые ключи, без файлов ключей.
use super::*;
use crate::mldsa65::{Domain, Mldsa65KeyPair};

#[test]
fn pq03_topology_dual_schema_bounds_pins_and_downgrade() {
    let (pem, public) = tests::operator();
    let pq = Mldsa65KeyPair::generate().unwrap();
    let pool = canonical_pool_digest(&["127.0.0.1:443", "127.0.0.2:443"]).unwrap();
    let body = tests::body_for(3, 900, 1200, pool);
    let mut trust = TopologyTrust {
        operator_public_key: public,
        operator_mldsa65_public_key: Some(hex::encode(pq.public_key().unwrap())),
        minimum_version: 3,
        consumed_through: None,
    };
    let now = UNIX_EPOCH + Duration::from_secs(1000);
    let envelope = seal_operator_envelope_v2(pem.as_bytes(), &pq, &body).unwrap();
    assert!(envelope.len() > MAX_ENVELOPE);
    assert!(verify_snapshot(envelope.as_bytes(), &trust, pool, now).is_ok());
    assert!(inspect_snapshot_envelope(envelope.as_bytes()).is_ok());
    let required = RequiredTopologySnapshot {
        trust: trust.clone(),
        envelope: envelope.clone(),
    };
    assert!(serde_json::from_str::<RequiredTopologySnapshot>(
        &serde_json::to_string(&required).unwrap()
    )
    .is_ok());
    let legacy = seal_operator_envelope(pem.as_bytes(), &body).unwrap();
    assert!(verify_snapshot(legacy.as_bytes(), &trust, pool, now).is_err());
    trust.operator_mldsa65_public_key = None;
    assert!(verify_snapshot(legacy.as_bytes(), &trust, pool, now).is_ok());
    assert!(verify_snapshot(envelope.as_bytes(), &trust, pool, now).is_err());
}

fn test_dual_snapshot() -> (String, Mldsa65KeyPair, SnapshotBody, TopologyTrust) {
    let (pem, public) = tests::operator();
    let pq = Mldsa65KeyPair::generate().unwrap();
    let pool = canonical_pool_digest(&["127.0.0.1:443", "127.0.0.2:443"]).unwrap();
    let body = tests::body_for(3, 900, 1200, pool);
    let trust = TopologyTrust {
        operator_public_key: public,
        operator_mldsa65_public_key: Some(hex::encode(pq.public_key().unwrap())),
        minimum_version: 3,
        consumed_through: None,
    };
    (pem, pq, body, trust)
}

#[test]
fn pq03_topology_missing_tampered_and_foreign_key_refusals() {
    let (pem, pq, body, trust) = test_dual_snapshot();
    let pool = body.pool_digest;
    let now = UNIX_EPOCH + Duration::from_secs(1000);
    let envelope = seal_operator_envelope_v2(pem.as_bytes(), &pq, &body).unwrap();
    for field in [
        "signature",
        "mldsa65_signature",
        "provenance",
        "schema",
        "version",
    ] {
        let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        value[field] = match field {
            "version" => serde_json::json!(2),
            "schema" => serde_json::json!("v1"),
            "provenance" => serde_json::json!("test-tampered"),
            _ => serde_json::json!("00".repeat(value[field].as_str().unwrap().len() / 2)),
        };
        assert!(
            verify_snapshot(&serde_json::to_vec(&value).unwrap(), &trust, pool, now).is_err(),
            "{field}"
        );
    }
    for field in ["signature", "mldsa65_signature"] {
        let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        value.as_object_mut().unwrap().remove(field);
        assert!(verify_snapshot(&serde_json::to_vec(&value).unwrap(), &trust, pool, now).is_err());
    }
    let mut foreign = trust.clone();
    foreign.operator_mldsa65_public_key = Some(hex::encode(
        Mldsa65KeyPair::generate().unwrap().public_key().unwrap(),
    ));
    assert!(verify_snapshot(envelope.as_bytes(), &foreign, pool, now).is_err());
    foreign = trust.clone();
    foreign.operator_public_key = tests::operator().1;
    assert!(verify_snapshot(envelope.as_bytes(), &foreign, pool, now).is_err());
}

#[test]
fn pq03_topology_cross_domain_and_size_refusals() {
    let (pem, pq, body, trust) = test_dual_snapshot();
    let pool = body.pool_digest;
    let now = UNIX_EPOCH + Duration::from_secs(1000);
    let envelope = seal_operator_envelope_v2(pem.as_bytes(), &pq, &body).unwrap();
    let legacy = seal_operator_envelope(pem.as_bytes(), &body).unwrap();
    for length in [0, 6616, 6620, 4840, 9254] {
        let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        value["mldsa65_signature"] = serde_json::json!("0".repeat(length));
        assert!(verify_snapshot(&serde_json::to_vec(&value).unwrap(), &trust, pool, now).is_err());
    }
    let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
    value["mldsa65_signature"] = serde_json::json!(hex::encode(
        pq.sign(
            Domain::new(b"AEGIS-RELEASE-MLDSA65-V1\0").unwrap(),
            &body.canonical_v2_facts().unwrap()
        )
        .unwrap()
    ));
    assert!(verify_snapshot(&serde_json::to_vec(&value).unwrap(), &trust, pool, now).is_err());
    let oversized = format!("{}{}", envelope, " ".repeat(MAX_ENVELOPE_V2 + 1));
    assert!(inspect_snapshot_envelope(oversized.as_bytes()).is_err());
    let oversized_v1 = format!("{}{}", legacy, " ".repeat(MAX_ENVELOPE));
    assert!(inspect_snapshot_envelope(oversized_v1.as_bytes()).is_err());
}

#[test]
fn pq03_topology_exact_v2_envelope_bound_and_pin_validation() {
    let (pem, public) = tests::operator();
    let pq = Mldsa65KeyPair::generate().unwrap();
    let pool = canonical_pool_digest(&["127.0.0.1:443", "127.0.0.2:443"]).unwrap();
    let mut body = tests::body_for(u64::MAX, u64::MAX - 1000, u64::MAX, pool);
    body.provenance = "a".repeat(MAX_PROVENANCE);
    let text = seal_operator_envelope_v2(pem.as_bytes(), &pq, &body).unwrap();
    assert_eq!(text.len(), MAX_ENVELOPE_V2);
    assert_eq!(MAX_ENVELOPE_V2, 7174);
    assert!(inspect_snapshot_envelope(text.as_bytes()).is_ok());
    assert!(inspect_snapshot_envelope(format!("{text} ").as_bytes()).is_err());
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value.as_object_mut().unwrap().remove("schema");
    value.as_object_mut().unwrap().remove("mldsa65_signature");
    let stripped = serde_json::to_vec(&value).unwrap();
    let trust = TopologyTrust {
        operator_public_key: public,
        operator_mldsa65_public_key: None,
        minimum_version: 1,
        consumed_through: None,
    };
    assert_eq!(
        verify_snapshot(&stripped, &trust, pool, UNIX_EPOCH),
        Err(SnapshotError::Signature)
    );
    for pin in [
        serde_json::Value::Null,
        serde_json::json!("00"),
        serde_json::json!("00".repeat(1952)),
    ] {
        let mut encoded = serde_json::to_value(&trust).unwrap();
        encoded["operator_mldsa65_public_key"] = pin;
        assert!(serde_json::from_value::<TopologyTrust>(encoded).is_err());
    }
}
