//! Real process restarts: only the independent state files cross each probe.
use super::{store, KxFloor};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use std::{path::Path, process::Command};

const NOW: u64 = 1_800_000_000;

fn authority() -> (String, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
}

fn statement(ca: &str, key: &str, revision: u64, minimum: u8, before: u64) -> Vec<u8> {
    serde_json::to_vec(
        &KxFloor::sign(
            ca.as_bytes(),
            key.as_bytes(),
            revision,
            minimum,
            before,
            NOW + 100,
            before,
        )
        .unwrap(),
    )
    .unwrap()
}

fn restarted(dir: &Path, now: u64, expected: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "secure_channel::kx_floor::state_tests::floor_r2_process_probe",
            "--nocapture",
        ])
        .env("AEGIS_PQ_FLOOR_PROBE_DIR", dir)
        .env("AEGIS_PQ_FLOOR_PROBE_NOW", now.to_string())
        .env("AEGIS_PQ_FLOOR_PROBE_EXPECTED", expected)
        .status()
        .unwrap();
    assert!(status.success(), "restarted probe failed");
}

#[test]
fn floor_r2_process_probe() {
    let Some(dir) = std::env::var_os("AEGIS_PQ_FLOOR_PROBE_DIR") else {
        return;
    };
    let dir = Path::new(&dir);
    let ca = std::fs::read(dir.join("ca.pem")).unwrap();
    let now = std::env::var("AEGIS_PQ_FLOOR_PROBE_NOW")
        .unwrap()
        .parse()
        .unwrap();
    let actual = store::minimum(&dir.join("floor.json"), &ca, now)
        .map_or_else(|_| "refused".to_owned(), |minimum| minimum.to_string());
    assert_eq!(
        actual,
        std::env::var("AEGIS_PQ_FLOOR_PROBE_EXPECTED").unwrap()
    );
}

#[test]
fn floor_r2_restart_preserves_revision_transcript_activation_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = authority();
    std::fs::write(dir.path().join("ca.pem"), &ca).unwrap();
    let path = dir.path().join("floor.json");
    let old = statement(&ca, &key, 1, 0, NOW);
    std::fs::write(&path, &old).unwrap();
    restarted(dir.path(), NOW, "0");
    std::fs::write(&path, statement(&ca, &key, 2, 1, NOW + 10)).unwrap();
    restarted(dir.path(), NOW + 1, "0");
    restarted(dir.path(), NOW + 10, "1");
    restarted(dir.path(), NOW + 1, "1");
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(store::state_path(&path)).unwrap()).unwrap();
    assert_eq!(state["memory"]["accepted"]["revision"], 2);
    assert_eq!(state["memory"]["activated_at"], NOW + 10);
    assert_eq!(
        state["memory"]["transcript_sha256"].as_str().unwrap().len(),
        64
    );
    std::fs::write(&path, old).unwrap();
    restarted(dir.path(), NOW + 10, "refused");
    std::fs::write(&path, statement(&ca, &key, 2, 0, NOW)).unwrap();
    restarted(dir.path(), NOW + 10, "refused");
    std::fs::write(&path, statement(&ca, &key, 3, 0, NOW)).unwrap();
    restarted(dir.path(), NOW + 10, "0");
    restarted(dir.path(), NOW + 100, "refused");
    restarted(dir.path(), NOW + 1, "refused");
}

#[test]
fn floor_r2_state_corruption_absence_and_busy_lock_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = authority();
    let path = dir.path().join("floor.json");
    std::fs::write(&path, statement(&ca, &key, 1, 0, NOW)).unwrap();
    assert_eq!(store::minimum(&path, ca.as_bytes(), NOW).unwrap(), 0);
    let state_path = store::state_path(&path);
    let bytes = std::fs::read(&state_path).unwrap();
    let mut lock_path = state_path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .unwrap();
    lock.try_lock().unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
    drop(lock);
    assert_eq!(store::minimum(&path, ca.as_bytes(), NOW).unwrap(), 0);
    for corrupt in [b"{}".as_slice(), b"", b"{\"version\":2}"] {
        std::fs::write(&state_path, corrupt).unwrap();
        assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
    }
    let mut state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    state["memory"]["transcript_sha256"] = "00".repeat(32).into();
    std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
    std::fs::remove_file(state_path).unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
}

#[test]
fn floor_r2_unknown_values_and_uninitialized_future_never_mean_zero() {
    let (ca, key) = authority();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("floor.json");
    let future = statement(&ca, &key, 2, 1, NOW + 10);
    std::fs::write(&path, &future).unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
    // Even its closed staging interval must durably remember revision 2.
    std::fs::write(&path, statement(&ca, &key, 1, 0, NOW)).unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
    std::fs::write(&path, &future).unwrap();
    assert_eq!(store::minimum(&path, ca.as_bytes(), NOW + 10).unwrap(), 1);
    for (field, value) in [("version", 2), ("minimum", 2), ("minimum", 255)] {
        let mut malformed: serde_json::Value = serde_json::from_slice(&future).unwrap();
        malformed[field] = value.into();
        std::fs::write(&path, serde_json::to_vec(&malformed).unwrap()).unwrap();
        assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
    }
    std::fs::write(&path, future).unwrap();
    assert_eq!(store::minimum(&path, ca.as_bytes(), NOW).unwrap(), 1);
}

#[test]
fn floor_r2_missing_document_at_activation_does_not_reset_the_observation() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = authority();
    let path = dir.path().join("floor.json");
    std::fs::write(&path, statement(&ca, &key, 1, 0, NOW)).unwrap();
    assert_eq!(store::minimum(&path, ca.as_bytes(), NOW).unwrap(), 0);
    let future = statement(&ca, &key, 2, 1, NOW + 10);
    std::fs::write(&path, &future).unwrap();
    assert_eq!(store::minimum(&path, ca.as_bytes(), NOW + 1).unwrap(), 0);
    std::fs::remove_file(&path).unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW + 10).is_err());
    std::fs::write(&path, future).unwrap();
    assert_eq!(store::minimum(&path, ca.as_bytes(), NOW + 1).unwrap(), 1);
}

fn future_rollback_after_clock_jump(remove_document: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = authority();
    std::fs::write(dir.path().join("ca.pem"), &ca).unwrap();
    let path = dir.path().join("floor.json");
    let signed = |revision, minimum, before, after| {
        serde_json::to_vec(
            &KxFloor::sign(
                ca.as_bytes(),
                key.as_bytes(),
                revision,
                minimum,
                before,
                after,
                before,
            )
            .unwrap(),
        )
        .unwrap()
    };
    // Review steps 1–3: accepted 0, latched 1, staged higher-revision 0.
    std::fs::write(&path, signed(1, 0, NOW, NOW + 10000)).unwrap();
    restarted(dir.path(), NOW, "0");
    std::fs::write(&path, signed(2, 1, NOW, NOW + 10000)).unwrap();
    restarted(dir.path(), NOW + 1, "1");
    let rollback = signed(3, 0, NOW + 1000, NOW + 5000);
    std::fs::write(&path, &rollback).unwrap();
    restarted(dir.path(), NOW + 2, "1");
    // Steps 4–6: both paths restart between the jump and clock rollback.
    if remove_document {
        let state_path = store::state_path(&path);
        let staged_state = std::fs::read(&state_path).unwrap();
        std::fs::remove_file(&path).unwrap();
        restarted(dir.path(), NOW + 1000, "refused");
        assert_eq!(std::fs::read(&state_path).unwrap(), staged_state);
        std::fs::write(&path, &rollback).unwrap();
    } else {
        restarted(dir.path(), NOW + 1000, "0");
    }
    restarted(dir.path(), NOW + 2, "1");
    restarted(dir.path(), NOW + 1000, "0");
    // Step 7: observed expiry stays closed after another clock rollback.
    restarted(dir.path(), NOW + 5000, "refused");
    restarted(dir.path(), NOW + 2, "refused");
}

#[test]
fn floor_r3_future_zero_missing_document_does_not_release_previous_one() {
    future_rollback_after_clock_jump(true);
}

#[test]
fn floor_r3_future_zero_uses_call_clock_after_successful_activation() {
    future_rollback_after_clock_jump(false);
}

#[test]
fn floor_r3_initial_read_failure_does_not_create_state() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, _) = authority();
    let path = dir.path().join("floor.json");
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
    assert!(!store::state_path(&path).exists());
}

#[test]
fn floor_r3_missing_zero_at_expiry_stays_closed_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = authority();
    std::fs::write(dir.path().join("ca.pem"), &ca).unwrap();
    let path = dir.path().join("floor.json");
    let zero = statement(&ca, &key, 1, 0, NOW);
    std::fs::write(&path, &zero).unwrap();
    restarted(dir.path(), NOW, "0");
    std::fs::remove_file(&path).unwrap();
    restarted(dir.path(), NOW + 100, "refused");
    std::fs::write(&path, zero).unwrap();
    restarted(dir.path(), NOW, "refused");
}
