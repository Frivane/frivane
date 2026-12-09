use super::*;
use aegis_core::{
    own_fleet::{envelope, Manifest, Server, SignedManifest, Trust, SCHEMA},
    secret_file,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{fs, os::unix::fs::PermissionsExt};

#[path = "update_tests.rs"]
mod update_tests;

pub(crate) struct Fixture {
    pub(crate) directory: tempfile::TempDir,
    key: rcgen::KeyPair,
    pub(crate) binding: Binding,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap().pem();
        let binding = Binding {
            version: 1,
            profile_sha256: "ab".repeat(32),
            fleet_id: "cd".repeat(32),
            signing_key: hex::encode(key.public_key_raw()),
            mldsa65_key: None,
            device_ca_sha256: ca_digest(ca.as_bytes()).unwrap(),
        };
        for (name, bytes) in [
            (".lock", b"".as_slice()),
            ("bundle-profile.sha256", binding.profile_sha256.as_bytes()),
            ("device-ca.pem", ca.as_bytes()),
        ] {
            secret_file::write_private_new(&directory.path().join(name), bytes).unwrap();
        }
        Self {
            directory,
            key,
            binding,
        }
    }

    pub(crate) fn document(&self, revision: u64, issued: u64, expires: u64) -> Vec<u8> {
        let manifest = Manifest {
            schema: SCHEMA.into(),
            fleet_id: self.binding.fleet_id.clone(),
            revision,
            issued_at_unix_secs: issued,
            expires_at_unix_secs: expires,
            home_exits: Vec::new(),
            servers: vec![Server {
                id: format!("generation-{revision}"),
                relay: format!("192.0.2.{revision}:443").parse().unwrap(),
                enrollment: "192.0.2.1:9445".parse().unwrap(),
                outer_server_name: "relay.example.invalid".into(),
                inner_server_name: "inner.example.invalid".into(),
                enrollment_server_name: "enroll.example.invalid".into(),
                outer_ca_sha256: "11".repeat(32),
                inner_ca_sha256: "22".repeat(32),
                device_ca_sha256: self.binding.device_ca_sha256.clone(),
                role: Default::default(),
                exit_country: None,
            }],
        };
        let signer = rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                self.key.serialize_der(),
            )))
            .unwrap()
            .choose_scheme(&[rustls::SignatureScheme::ED25519])
            .unwrap();
        let signature = hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap());
        serde_json::to_vec(&SignedManifest {
            manifest,
            signature,
        })
        .unwrap()
    }

    pub(crate) fn armor(&self, bytes: &[u8], now: u64) -> String {
        envelope::issue(
            bytes,
            &Trust {
                fleet_id: self.binding.fleet_id.clone(),
                signing_key: self.key.public_key_raw().try_into().unwrap(),
                mldsa65_key: None,
                device_ca_sha256: self.binding.device_ca_sha256.clone(),
            },
            now,
        )
        .unwrap()
    }
}

#[test]
fn envelope_commit_recovers_expired_fleet_and_rejection_preserves_disk_and_trust() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, 100, 200),
        100,
    )
    .unwrap();
    let path = dir.join(FILE);
    let previous = fs::File::open(&path).unwrap();
    let old = fs::read(&path).unwrap();
    let binding = fs::read(dir.join("own-fleet-trust.json")).unwrap();
    let fresh = fixture.armor(&fixture.document(2, 300, 400), 300);
    let server = import_envelope(dir, fresh.as_bytes(), 300).unwrap();
    assert_eq!(server.id, "generation-2");
    let restored = read(dir).unwrap().unwrap();
    assert_eq!(restored.checkpoint.revision, 2);
    assert_eq!(restored.verify(300).unwrap().servers(), [server]);
    use std::io::Read;
    let mut held = Vec::new();
    previous.take(256 * 1024).read_to_end(&mut held).unwrap();
    assert_eq!(held, old);
    let accepted = fs::read(&path).unwrap();
    let stale = fixture.armor(&fixture.document(1, 300, 400), 300);
    let foreign = Fixture::new();
    let foreign_text = foreign.armor(&foreign.document(3, 300, 400), 300);
    for (text, now) in [
        (b"broken".as_slice(), 301),
        (fresh.as_bytes(), 400),
        (fresh.as_bytes(), 299),
        (stale.as_bytes(), 301),
        (foreign_text.as_bytes(), 301),
    ] {
        assert!(import_envelope(dir, text, now).is_err());
        assert_eq!(fs::read(&path).unwrap(), accepted);
        assert_eq!(fs::read(dir.join("own-fleet-trust.json")).unwrap(), binding);
    }
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn envelope_import_requires_existing_trust_and_exclusive_identity_lock() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let bytes = fixture.document(1, 100, 200);
    let text = fixture.armor(&bytes, 100);
    assert!(import_envelope(dir, text.as_bytes(), 100).is_err());
    assert!(!dir.join(FILE).exists());
    assert!(!dir.join("own-fleet-trust.json").exists());
    install(dir, fixture.binding.clone(), &bytes, 100).unwrap();
    let held = crate::protected_identity_store::ProtectedIdentityStore::open_existing(dir).unwrap();
    let previous = fs::read(dir.join(FILE)).unwrap();
    assert!(import_envelope(dir, text.as_bytes(), 101).is_err());
    assert_eq!(fs::read(dir.join(FILE)).unwrap(), previous);
    drop(held);
    import_envelope(dir, text.as_bytes(), 101).unwrap();
}

#[test]
fn reinstall_after_manifest_loss_rejects_a_revision_older_than_the_last_update() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let old = fixture.document(1, 100, 200);
    let current = fixture.document(2, 100, 200);
    install(dir, fixture.binding.clone(), &old, 100).unwrap();
    mutate(dir, |state| state.update(&current, 110)).unwrap();
    fs::remove_file(dir.join(FILE)).unwrap();
    assert!(install(dir, fixture.binding.clone(), &old, 111).is_err());
    assert!(!dir.join(FILE).exists());
    let changed = fixture.document(2, 101, 200);
    assert!(install(dir, fixture.binding.clone(), &changed, 111).is_err());
    assert!(install(dir, fixture.binding.clone(), &current, 109).is_err());
    install(dir, fixture.binding.clone(), &current, 111).unwrap();
    assert_eq!(read(dir).unwrap().unwrap().checkpoint.revision, 2);
}

#[test]
fn reinstall_remembers_the_revision_accepted_by_an_envelope() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let old = fixture.document(1, 100, 200);
    install(dir, fixture.binding.clone(), &old, 100).unwrap();
    let current = fixture.document(3, 100, 200);
    import_envelope(dir, fixture.armor(&current, 110).as_bytes(), 110).unwrap();
    fs::remove_file(dir.join(FILE)).unwrap();
    assert!(install(dir, fixture.binding.clone(), &old, 111).is_err());
    install(dir, fixture.binding.clone(), &current, 111).unwrap();
    assert_eq!(read(dir).unwrap().unwrap().checkpoint.revision, 3);
}

#[test]
fn binding_without_manifest_or_retained_checkpoint_cannot_restart_trust() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    secret_file::write_private_new(
        &dir.join("own-fleet-trust.json"),
        &serde_json::to_vec(&fixture.binding).unwrap(),
    )
    .unwrap();
    assert!(install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, 100, 200),
        100
    )
    .is_err());
    assert!(!dir.join(FILE).exists());
}

#[test]
fn retained_checkpoint_is_private_and_an_interrupted_publication_fails_closed() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let old = fixture.document(1, 100, 200);
    let next = fixture.document(2, 100, 200);
    install(dir, fixture.binding.clone(), &old, 100).unwrap();
    let checkpoint = dir.join("own-fleet-checkpoint.json");
    assert_eq!(
        fs::metadata(&checkpoint).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Prevent only the manifest replacement, after the checkpoint is durable.
    let alias = dir.join("held-manifest");
    assert!(mutate(dir, |state| {
        state.update(&next, 110)?;
        fs::hard_link(dir.join(FILE), &alias)?;
        Ok(())
    })
    .is_err());
    fs::remove_file(alias).unwrap();
    assert!(read(dir).is_err());
    fs::remove_file(dir.join(FILE)).unwrap();
    assert!(install(dir, fixture.binding.clone(), &old, 111).is_err());
    install(dir, fixture.binding.clone(), &next, 111).unwrap();
    assert_eq!(read(dir).unwrap().unwrap().checkpoint.revision, 2);
}

#[test]
fn two_threads_serialize_updates_and_preferences_for_the_same_directory() {
    use std::{sync::mpsc, thread, time::Duration};
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, 100, 200),
        100,
    )
    .unwrap();
    let next = fixture.document(2, 100, 200);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (started_tx, started_rx) = mpsc::channel();
    let (finished_tx, finished_rx) = mpsc::channel();
    let first_path = dir.to_owned();
    let first = thread::spawn(move || {
        mutate(&first_path, |state| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            state.update(&next, 110)
        })
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // The dot alias must resolve to the same process-local gate.
    let second_path = dir.join(".");
    let second = thread::spawn(move || {
        started_tx.send(()).unwrap();
        let result = mutate(&second_path, |state| {
            assert_eq!(state.checkpoint.revision, 2);
            state.succeeded("generation-2", 111)
        });
        finished_tx.send(()).unwrap();
        result
    });
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let completed_early = finished_rx.recv_timeout(Duration::from_millis(100)).is_ok();
    release_tx.send(()).unwrap();
    let first_result = first.join().unwrap();
    let second_result = second.join().unwrap();
    assert!(
        !completed_early,
        "the second mutation must wait for the first"
    );
    first_result.unwrap();
    second_result.unwrap();
    let state = read(dir).unwrap().unwrap();
    assert_eq!(state.checkpoint.revision, 2);
    assert_eq!(state.preferred.as_deref(), Some("generation-2"));
}

#[test]
fn failed_preference_publication_keeps_the_same_generation_usable() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, 100, 200),
        100,
    )
    .unwrap();
    let alias = dir.join("held-manifest");
    assert!(mutate(dir, |state| {
        state.succeeded("generation-1", 110)?;
        fs::hard_link(dir.join(FILE), &alias)?;
        Ok(())
    })
    .is_err());
    fs::remove_file(alias).unwrap();
    let state = read(dir).unwrap().unwrap();
    assert_eq!(state.checkpoint.last_seen_unix_secs, 110);
    assert!(state.preferred.is_none());
    state.verify(110).unwrap();
    assert!(state.verify(109).is_err());
}
