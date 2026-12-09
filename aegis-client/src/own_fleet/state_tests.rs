use super::*;
use aegis_core::own_fleet::{Manifest, SignedManifest, SCHEMA};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

pub(crate) fn fixture() -> (Binding, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let binding = Binding {
        version: 1,
        profile_sha256: "ab".repeat(32),
        fleet_id: "cd".repeat(32),
        signing_key: hex::encode(key.public_key_raw()),
        mldsa65_key: None,
        device_ca_sha256: "ef".repeat(32),
    };
    let server = |id: &str, address: &str| aegis_core::own_fleet::Server {
        id: id.into(),
        relay: address.parse().unwrap(),
        enrollment: "192.0.2.1:9445".parse().unwrap(),
        outer_server_name: "relay.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: "11".repeat(32),
        inner_ca_sha256: "22".repeat(32),
        device_ca_sha256: binding.device_ca_sha256.clone(),
        role: Default::default(),
        exit_country: None,
    };
    let manifest = Manifest {
        schema: SCHEMA.into(),
        fleet_id: binding.fleet_id.clone(),
        revision: 1,
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 200,
        home_exits: Vec::new(),
        servers: vec![
            server("one", "192.0.2.1:443"),
            server("two", "192.0.2.2:443"),
        ],
    };
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let signature = hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap());
    (
        binding,
        serde_json::to_vec(&SignedManifest {
            manifest,
            signature,
        })
        .unwrap(),
    )
}

#[test]
fn restart_preserves_checkpoint_and_last_success() {
    let (binding, bytes) = fixture();
    let mut state = State::install(binding, &bytes, 100).unwrap();
    state.succeeded("two", 101).unwrap();
    let restored: State = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    let fleet = restored.verify(102).unwrap();
    let mut cycle = fleet.attempts(102, restored.preferred.as_deref()).unwrap();
    assert_eq!(cycle.current(102).unwrap().unwrap().id, "two");
    assert_eq!(
        cycle
            .failed(
                aegis_core::own_fleet::Failure::TransportBeforeAuthentication,
                102
            )
            .unwrap()
            .unwrap()
            .id,
        "one"
    );
    assert!(cycle
        .failed(aegis_core::own_fleet::Failure::Authorization, 102)
        .unwrap()
        .is_none());
}

#[test]
fn rejected_update_does_not_replace_state_and_expiry_never_becomes_legacy() {
    let (binding, bytes) = fixture();
    let mut state = State::install(binding, &bytes, 100).unwrap();
    let previous = serde_json::to_vec(&state).unwrap();
    assert!(state.update(b"{}", 101).is_err());
    assert_eq!(serde_json::to_vec(&state).unwrap(), previous);
    assert!(state.update(&bytes, 99).is_err());
    assert!(state.verify(200).is_err());
    assert!(state.succeeded("missing", 101).is_err());
}

#[test]
fn same_revision_is_accepted_only_with_the_same_transcript() {
    let (binding, bytes) = fixture();
    let mut state = State::install(binding, &bytes, 100).unwrap();
    state.update(&bytes, 101).unwrap();
    assert_eq!(state.checkpoint.last_seen_unix_secs, 101);
    let (other, replacement) = fixture();
    assert_ne!(other.signing_key, state.binding.signing_key);
    assert!(state.update(&replacement, 102).is_err());
    assert_eq!(state.checkpoint.last_seen_unix_secs, 101);
}
