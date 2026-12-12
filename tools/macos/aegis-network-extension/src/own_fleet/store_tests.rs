use super::store::Store;
use aegis_client::own_fleet::Binding;
use aegis_core::own_fleet::{Manifest, Server, SignedManifest, SCHEMA};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fixture() -> (Binding, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let binding = Binding {
        version: 1,
        profile_sha256: "ab".repeat(32),
        fleet_id: "cd".repeat(32),
        signing_key: hex(key.public_key_raw()),
        mldsa65_key: None,
        device_ca_sha256: "ef".repeat(32),
    };
    let manifest = Manifest {
        schema: SCHEMA.into(),
        fleet_id: binding.fleet_id.clone(),
        revision: 1,
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 200,
        home_exits: vec![],
        servers: vec![Server {
            id: "one".into(),
            relay: "192.0.2.1:443".parse().unwrap(),
            enrollment: "192.0.2.1:9445".parse().unwrap(),
            outer_server_name: "relay.example.invalid".into(),
            inner_server_name: "inner.example.invalid".into(),
            enrollment_server_name: "enroll.example.invalid".into(),
            outer_ca_sha256: "11".repeat(32),
            inner_ca_sha256: "22".repeat(32),
            device_ca_sha256: binding.device_ca_sha256.clone(),
            role: Default::default(),
            exit_country: None,
        }],
    };
    let signature = aegis_core::secure_channel::enrollment::protocol::sign_message(
        key.serialize_pem().as_bytes(),
        &manifest.signing_bytes().unwrap(),
    )
    .unwrap();
    (
        binding,
        serde_json::to_vec(&SignedManifest {
            manifest,
            signature: hex(&signature),
        })
        .unwrap(),
    )
}

fn root(label: &str) -> PathBuf {
    crate::carrier_memory::tests::private_temp(label, 0o700)
}

fn store(root: &std::path::Path, write: bool) -> Store {
    // SAFETY: geteuid has no preconditions.
    Store::open(root, unsafe { libc::geteuid() }, write)
        .unwrap()
        .unwrap()
}

#[test]
fn app_group_fleet_survives_restart_with_private_atomic_records() {
    let root = root("fleet-restart");
    let (binding, manifest) = fixture();
    let initial = store(&root, true);
    initial.install(binding, &manifest, 100).unwrap();
    let path = root.join("own-fleet/state.json");
    let old_inode = fs::metadata(&path).unwrap().ino();
    initial
        .mutate(101, |state| {
            state
                .succeeded("one", 101)
                .map_err(|_| std::io::ErrorKind::InvalidData.into())
        })
        .unwrap();
    assert_ne!(old_inode, fs::metadata(&path).unwrap().ino());
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(
        fs::metadata(root.join("own-fleet/trust.json"))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    drop(initial);
    let restored = store(&root, false).read().unwrap().unwrap();
    assert_eq!(restored.preferred.as_deref(), Some("one"));
    assert_eq!(restored.checkpoint.last_seen_unix_secs, 101);
    assert!(restored.verify(200).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn rejected_update_and_missing_state_never_reset_retained_trust() {
    let root = root("fleet-rejected");
    let (binding, manifest) = fixture();
    let initial = store(&root, true);
    initial.install(binding.clone(), &manifest, 100).unwrap();
    let path = root.join("own-fleet/state.json");
    let before = fs::read(&path).unwrap();
    assert!(initial
        .mutate(101, |state| state
            .update(b"forged", 101)
            .map_err(|_| std::io::ErrorKind::InvalidData.into()))
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::remove_file(&path).unwrap();
    assert!(initial.read().is_err());
    assert!(initial.install(binding, &manifest, 100).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn active_read_generation_blocks_update_and_substitution_is_refused() {
    let root = root("fleet-lease");
    let (binding, manifest) = fixture();
    store(&root, true).install(binding, &manifest, 100).unwrap();
    let held = store(&root, false);
    // SAFETY: geteuid has no preconditions.
    assert!(Store::open(&root, unsafe { libc::geteuid() }, true).is_err());
    drop(held);
    let path = root.join("own-fleet/state.json");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store(&root, false).read().is_err());
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(root.join("own-fleet/trust.json"), &path).unwrap();
    assert!(store(&root, false).read().is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_live_capture_observes_the_clock_floor_of_a_later_authentication() {
    let root = root("fleet-clock-floor");
    let (binding, manifest) = fixture();
    store(&root, true).install(binding, &manifest, 100).unwrap();
    // SAFETY: geteuid has no preconditions.
    let capture =
        super::capture::Capture::open(&root, unsafe { libc::geteuid() }, &"ab".repeat(32))
            .unwrap()
            .unwrap();
    capture.remember("one", 102).unwrap();
    assert!(capture.check_time(101).is_err());
    assert!(capture.check_time(102).is_ok());
    assert!(capture.check_time(200).is_err());
    drop(capture);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn v2_owner_handoff_and_app_group_keep_the_full_second_pin_after_restart() {
    use aegis_core::{
        mldsa65::{Domain, Mldsa65KeyPair},
        own_fleet::{SignedManifestV2, MLDSA65_DOMAIN, SCHEMA_V2},
    };
    let (mut binding, legacy) = fixture();
    let legacy: SignedManifest = serde_json::from_slice(&legacy).unwrap();
    let mut manifest = legacy.manifest;
    manifest.schema = SCHEMA_V2.into();
    let ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let pq = Mldsa65KeyPair::generate().unwrap();
    binding.version = 2;
    binding.signing_key = hex(ed.public_key_raw());
    binding.mldsa65_key = Some(hex(&pq.public_key().unwrap()));
    let signature = aegis_core::secure_channel::enrollment::protocol::sign_message(
        ed.serialize_pem().as_bytes(),
        &manifest.signing_bytes().unwrap(),
    )
    .unwrap();
    let signed = SignedManifestV2 {
        signature: hex(&signature),
        mldsa65_signature: hex(&pq
            .sign(
                Domain::new(MLDSA65_DOMAIN).unwrap(),
                &manifest.canonical_bytes().unwrap(),
            )
            .unwrap()),
        manifest,
    };
    let document = serde_json::to_vec(&signed).unwrap();
    let handoff =
        serde_json::to_vec(&serde_json::json!({"binding": binding, "manifest": signed})).unwrap();
    let request = super::exchange::file_request(&handoff, false).unwrap();
    let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
    assert_eq!(request["document"].as_str().unwrap().as_bytes(), document);
    let root = root("fleet-v2-restart");
    store(&root, true)
        .install(binding.clone(), &document, 100)
        .unwrap();
    assert!(
        fs::metadata(root.join("own-fleet/trust.json"))
            .unwrap()
            .len()
            > 4096
    );
    let restored = store(&root, false).read().unwrap().unwrap();
    assert!(restored.binding == binding);
    restored.verify(101).unwrap();
    fs::remove_dir_all(root).unwrap();
}
