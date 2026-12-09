use super::{state::tests::fixture, State};
use aegis_core::own_fleet::{envelope, Trust};

fn armor(binding: &super::Binding, bytes: &[u8]) -> String {
    envelope::issue(
        bytes,
        &Trust {
            fleet_id: binding.fleet_id.clone(),
            signing_key: hex::decode(&binding.signing_key)
                .unwrap()
                .try_into()
                .unwrap(),
            mldsa65_key: None,
            device_ca_sha256: binding.device_ca_sha256.clone(),
        },
        100,
    )
    .unwrap()
}

#[test]
fn envelope_import_resets_exhausted_preference_and_survives_restart() {
    let (binding, bytes) = fixture();
    let text = armor(&binding, &bytes);
    let mut state = State::install(binding, &bytes, 100).unwrap();
    state.succeeded("two", 101).unwrap();
    let selected = state.import_envelope(text.as_bytes(), 102).unwrap();
    assert_eq!(selected.id, "one");
    assert!(state.preferred.is_none());
    let restored: State = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    assert_eq!(restored.checkpoint.last_seen_unix_secs, 102);
    assert_eq!(restored.verify(102).unwrap().servers()[0], selected);
}

#[test]
fn every_rejected_envelope_leaves_state_byte_for_byte_unchanged() {
    let (binding, bytes) = fixture();
    let text = armor(&binding, &bytes);
    let mut state = State::install(binding, &bytes, 100).unwrap();
    state.succeeded("two", 101).unwrap();
    let previous = serde_json::to_vec(&state).unwrap();
    let (foreign, foreign_bytes) = fixture();
    for (input, now) in [
        (b"broken".to_vec(), 102),
        (text.as_bytes().to_vec(), 200),
        (text.as_bytes().to_vec(), 100),
        (armor(&foreign, &foreign_bytes).into_bytes(), 102),
    ] {
        assert!(state.import_envelope(&input, now).is_err());
        assert_eq!(serde_json::to_vec(&state).unwrap(), previous);
    }
}
