use super::*;
use aegis_core::{
    mldsa65::{Domain, Mldsa65KeyPair},
    own_fleet::{envelope, Manifest, SignedManifest, SignedManifestV2, MLDSA65_DOMAIN, SCHEMA_V2},
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn fixture() -> (Binding, Vec<u8>) {
    let (mut binding, legacy) = tests::fixture();
    let signed: SignedManifest = serde_json::from_slice(&legacy).unwrap();
    let mut manifest: Manifest = signed.manifest;
    manifest.schema = SCHEMA_V2.into();
    let ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let pq = Mldsa65KeyPair::generate().unwrap();
    binding.version = 2;
    binding.signing_key = hex::encode(ed.public_key_raw());
    binding.mldsa65_key = Some(hex::encode(pq.public_key().unwrap()));
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            ed.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let bytes = serde_json::to_vec(&SignedManifestV2 {
        signature: hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap()),
        mldsa65_signature: hex::encode(
            pq.sign(
                Domain::new(MLDSA65_DOMAIN).unwrap(),
                &manifest.canonical_bytes().unwrap(),
            )
            .unwrap(),
        ),
        manifest,
    })
    .unwrap();
    (binding, bytes)
}

#[test]
fn binding_retains_both_keys_across_restart_and_refuses_version_or_key_downgrade() {
    let (binding, bytes) = fixture();
    let state = State::install(binding.clone(), &bytes, 100).unwrap();
    let encoded = serde_json::to_vec(&state).unwrap();
    let mut restored: State = serde_json::from_slice(&encoded).unwrap();
    restored.verify(101).unwrap();
    assert_eq!(restored.binding, binding);
    let before = serde_json::to_vec(&restored).unwrap();
    let (_, legacy) = tests::fixture();
    assert!(restored.update(&legacy, 101).is_err());
    assert!(restored.import_envelope(b"Version: 1", 101).is_err());
    assert_eq!(serde_json::to_vec(&restored).unwrap(), before);
    let text = envelope::issue(&bytes, &binding.trust().unwrap(), 101).unwrap();
    restored.import_envelope(text.as_bytes(), 101).unwrap();
    for key in [
        None,
        Some(String::new()),
        Some("ff".repeat(1951)),
        Some("ff".repeat(1953)),
        Some("FF".repeat(1952)),
    ] {
        let mut bad = binding.clone();
        bad.mldsa65_key = key;
        assert!(State::install(bad, &bytes, 100).is_err());
    }
    let mut bad = binding.clone();
    bad.version = 1;
    assert!(State::install(bad, &bytes, 100).is_err());
    let mut bad = binding;
    bad.mldsa65_key = Some("ff".repeat(1952));
    assert!(State::install(bad, &bytes, 100).is_err());
}
