use super::{held::HeldFleet, state::tests::fixture, State};

#[test]
fn held_snapshot_rejects_a_network_supplied_trust_key() {
    let (binding, bytes) = fixture();
    let state = State::install(binding.clone(), &bytes, 100).unwrap();
    let mut untrusted = binding.clone();
    untrusted.signing_key = "ff".repeat(32);
    assert!(HeldFleet::admit(&untrusted, state, 100).is_err());
}

#[test]
fn failed_held_update_preserves_the_current_snapshot() {
    let (binding, bytes) = fixture();
    let state = State::install(binding.clone(), &bytes, 100).unwrap();
    let held = HeldFleet::admit(&binding, state, 100).unwrap();
    assert!(held.updated(b"forged", 101).is_err());
    assert_eq!(held.state().checkpoint.revision, 1);
    assert!(held.prepare(101, |server| Ok(server.relay)).is_ok());
    assert!(held.prepare(200, |server| Ok(server.relay)).is_err());
}

#[test]
fn held_preparation_visits_every_server_and_aborts_before_publication() {
    let (binding, bytes) = fixture();
    let state = State::install(binding.clone(), &bytes, 100).unwrap();
    let held = HeldFleet::admit(&binding, state, 100).unwrap();
    let mut calls = Vec::new();
    assert!(held
        .prepare::<()>(100, |server| {
            calls.push(server.id.clone());
            if server.id == "two" {
                anyhow::bail!("held CA missing")
            }
            Ok(())
        })
        .is_err());
    assert_eq!(calls, ["one", "two"]);
    assert_eq!(held.state().checkpoint.revision, 1);
}
