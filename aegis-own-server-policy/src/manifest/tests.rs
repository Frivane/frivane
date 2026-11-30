use super::*;
use ring::signature::KeyPair;

#[test]
fn ownserver_os09_signed_build_cannot_be_changed_or_reinterpreted_as_legacy() {
    let rng = ring::rand::SystemRandom::new();
    let secret = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(secret.as_ref()).unwrap();
    let public: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
    let manifest = ReleaseManifest {
        arch: "x86_64".into(),
        installer_sha256: "ab".repeat(32),
        schema: SCHEMA.into(),
        server_sha256: "cd".repeat(32),
        version: "human-label".into(),
        registry_format: GUARDED_FORMAT.into(),
        build_number: 100,
        signing_key_id: crate::key_id(&public),
    };
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let signature = pair.sign(&message(&bytes));
    assert_eq!(
        verify_signature(&public, &bytes, signature.as_ref())
            .unwrap()
            .build_number,
        100
    );
    let mut changed = manifest;
    changed.build_number = 99;
    assert!(verify_signature(
        &public,
        &serde_json::to_vec(&changed).unwrap(),
        signature.as_ref()
    )
    .is_err());
    assert!(verify_signature(&public, &bytes, pair.sign(&bytes).as_ref()).is_err());
}
