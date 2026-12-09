use super::*;
use crate::mldsa65::{Domain, Mldsa65KeyPair};

fn fixture() -> (Trust, Vec<u8>) {
    let pq = Mldsa65KeyPair::generate().unwrap();
    let mut trust = tests::trust();
    trust.mldsa65_key = Some(pq.public_key().unwrap());
    let mut body = tests::manifest();
    body.schema = "aegis_fleet_servers_v2".into();
    let ed: SignedManifest = serde_json::from_slice(&tests::signed(body.clone())).unwrap();
    let signature = pq
        .sign(
            Domain::new(b"AEGIS-FLEET-MLDSA65-V1\0").unwrap(),
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
    let bytes = serde_json::to_vec(&serde_json::json!({
        "manifest": body, "signature": ed.signature,
        "mldsa65_signature": hex::encode(signature),
    }))
    .unwrap();
    // Struct order is part of the signed document's canonical encoding.
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let bytes = format!(
        "{{\"manifest\":{},\"signature\":{},\"mldsa65_signature\":{}}}",
        serde_json::to_string(&body).unwrap(),
        value["signature"],
        value["mldsa65_signature"]
    )
    .into_bytes();
    (trust, bytes)
}

fn armor(document: &[u8], version: u8) -> Vec<u8> {
    let mut text = format!(
        "-----BEGIN DATA PACKAGE-----\nVersion: {version}\nExpires: 200\nSHA256: {}\n\n",
        hex::encode(Sha256::digest(document))
    );
    for chunk in document.chunks(32) {
        text.push_str(&hex::encode(chunk));
        text.push('\n');
    }
    text.push_str("-----END DATA PACKAGE-----\n");
    text.into_bytes()
}

fn reject_both(trust: &Trust, document: &[u8]) {
    assert!(trust.verify(document, 100, None).is_err());
    // Recompute the checksum: transport integrity cannot replace either signature.
    assert!(envelope::prepare(&armor(document, 2), trust, 100, None).is_err());
}

fn mutate(bytes: &[u8], change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    change(&mut value);
    // Keep field order canonical so failures reach signature admission.
    let manifest: Manifest = serde_json::from_value(value["manifest"].clone()).unwrap();
    let mut text = format!(
        "{{\"manifest\":{}",
        serde_json::to_string(&manifest).unwrap()
    );
    for name in ["signature", "mldsa65_signature"] {
        if let Some(signature) = value.get(name) {
            text.push_str(&format!(",\"{name}\":{signature}"));
        }
    }
    text.push('}');
    text.into_bytes()
}

#[test]
fn v2_and_v1_have_separate_admission_and_envelope_versions() {
    let (trust, bytes) = fixture();
    trust.verify(&bytes, 100, None).unwrap();
    let text = envelope::issue(&bytes, &trust, 100).unwrap();
    assert!(text.contains("\nVersion: 2\n"));
    assert_eq!(
        envelope::prepare(text.as_bytes(), &trust, 100, None)
            .unwrap()
            .document(),
        bytes
    );
    assert!(envelope::prepare(&armor(&bytes, 1), &trust, 100, None).is_err());
    let legacy = tests::signed(tests::manifest());
    tests::trust().verify(&legacy, 100, None).unwrap();
    assert!(envelope::prepare(&armor(&legacy, 2), &tests::trust(), 100, None).is_err());
    assert!(trust.verify(&legacy, 100, None).is_err());
    assert!(envelope::prepare(&armor(&legacy, 1), &trust, 100, None).is_err());
    reject_both(&tests::trust(), &bytes);
}

#[test]
fn each_missing_or_invalid_half_and_changed_facts_fail_document_and_envelope() {
    let (trust, bytes) = fixture();
    for field in ["signature", "mldsa65_signature"] {
        reject_both(
            &trust,
            &mutate(&bytes, |v| {
                v.as_object_mut().unwrap().remove(field);
            }),
        );
        for replacement in [
            "".to_owned(),
            "00".repeat(if field == "signature" { 64 } else { 3309 }),
            "ff".repeat(3308),
            "ff".repeat(3310),
        ] {
            reject_both(&trust, &mutate(&bytes, |v| v[field] = replacement.into()));
        }
    }
    reject_both(
        &trust,
        &mutate(&bytes, |v| v["manifest"]["revision"] = 2.into()),
    );
    reject_both(
        &trust,
        &mutate(&bytes, |v| {
            v["manifest"]["schema"] = SCHEMA.into();
            v.as_object_mut().unwrap().remove("mldsa65_signature");
        }),
    );
    reject_both(
        &trust,
        &mutate(&bytes, |v| {
            let ed = v["signature"].clone();
            v["signature"] = v["mldsa65_signature"].clone();
            v["mldsa65_signature"] = ed;
        }),
    );
}

#[test]
fn either_foreign_key_or_foreign_valid_signature_fails_both_objects() {
    let (mut trust, bytes) = fixture();
    let (_, other) = fixture();
    let other: serde_json::Value = serde_json::from_slice(&other).unwrap();
    reject_both(
        &trust,
        &mutate(&bytes, |v| {
            v["mldsa65_signature"] = other["mldsa65_signature"].clone()
        }),
    );
    trust.mldsa65_key = Some(Mldsa65KeyPair::generate().unwrap().public_key().unwrap());
    reject_both(&trust, &bytes);
    let (mut trust, bytes) = fixture();
    trust.signing_key = [0; 32];
    reject_both(&trust, &bytes);
}

#[test]
fn document_and_armor_keep_the_global_caps() {
    let (trust, bytes) = fixture();
    let mut too_big = bytes;
    too_big.resize(MAX_DOCUMENT_BYTES + 1, b' ');
    reject_both(&trust, &too_big);
    assert!(envelope::prepare(
        &vec![b' '; envelope::MAX_ENVELOPE_BYTES + 1],
        &trust,
        100,
        None
    )
    .is_err());
}

#[test]
fn v2_wire_has_exact_signature_lengths_and_no_extra_or_ambiguous_fields() {
    let (trust, bytes) = fixture();
    let signed: SignedManifestV2 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(signed.signature.len(), 128);
    assert_eq!(signed.mldsa65_signature.len(), 6618);
    assert_eq!(
        bytes.len() - signed.manifest.canonical_bytes().unwrap().len(),
        MAX_DOCUMENT_BYTES - MAX_V2_MANIFEST_BYTES
    );
    for suffix in [",\"unknown\":0}", ",\"signature\":\"\"}"] {
        let mut bad = bytes[..bytes.len() - 1].to_vec();
        bad.extend_from_slice(suffix.as_bytes());
        reject_both(&trust, &bad);
    }
    let mut padded = bytes.clone();
    padded.push(b'\n');
    reject_both(&trust, &padded);
    reject_both(
        &trust,
        &mutate(&bytes, |v| {
            v.as_object_mut().unwrap().remove("signature");
            v.as_object_mut().unwrap().remove("mldsa65_signature");
        }),
    );
    let (_, foreign) = fixture();
    let foreign: SignedManifestV2 = serde_json::from_slice(&foreign).unwrap();
    reject_both(
        &trust,
        &mutate(&bytes, |v| {
            v["mldsa65_signature"] = foreign.mldsa65_signature.into()
        }),
    );
}

#[test]
fn fleet_mldsa_signature_cannot_use_another_objects_domain() {
    let pq = Mldsa65KeyPair::generate().unwrap();
    let mut trust = tests::trust();
    trust.mldsa65_key = Some(pq.public_key().unwrap());
    let mut manifest = tests::manifest();
    manifest.schema = SCHEMA_V2.into();
    let ed: SignedManifest = serde_json::from_slice(&tests::signed(manifest.clone())).unwrap();
    let wrong = pq
        .sign(
            Domain::new(b"AEGIS-RELEASE-MLDSA65-V1\0").unwrap(),
            &manifest.canonical_bytes().unwrap(),
        )
        .unwrap();
    let bytes = serde_json::to_vec(&SignedManifestV2 {
        manifest,
        signature: ed.signature,
        mldsa65_signature: hex::encode(wrong),
    })
    .unwrap();
    reject_both(&trust, &bytes);
}
