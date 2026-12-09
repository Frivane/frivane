use super::import_envelope;
use crate::own_fleet::{envelope_store_tests::Fixture, install, read, FILE};
use std::fs;

#[test]
fn android_import_commits_signed_recovery_and_preserves_state_on_refusal() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, 100, 200),
        100,
    )
    .unwrap();
    let text = fixture.armor(&fixture.document(2, 300, 400), 300);
    assert_eq!(import_envelope(dir, text.as_bytes(), 300), "fleet_imported");
    assert_eq!(read(dir).unwrap().unwrap().checkpoint.revision, 2);
    let accepted = fs::read(dir.join(FILE)).unwrap();
    let foreign = Fixture::new();
    let foreign_text = foreign.armor(&foreign.document(3, 300, 400), 300);
    for (bytes, now) in [
        (b"broken".as_slice(), 301),
        (foreign_text.as_bytes(), 301),
        (text.as_bytes(), 401),
        (text.as_bytes(), 299),
    ] {
        assert_eq!(import_envelope(dir, bytes, now), "fleet_rejected");
        assert_eq!(fs::read(dir.join(FILE)).unwrap(), accepted);
    }
}

#[test]
fn android_import_does_not_bootstrap_trust_from_an_envelope() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let text = fixture.armor(&fixture.document(1, 100, 200), 100);
    assert_eq!(
        import_envelope(dir, text.as_bytes(), 100),
        "fleet_unavailable"
    );
    assert!(!dir.join(FILE).exists());
}
