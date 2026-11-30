#![cfg(target_os = "linux")]

use aegis_core::secure_channel::ca_transition::ProfileTransition;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct OwnedChild(Option<Child>);

// Linux build.rs wraps fork for every package target. Name the rlib object
// explicitly, as in tests/common, even though this target drives only the CLI.
#[test]
fn linux_fork_wrapper_object_is_linked() {
    let ptr = aegis_client::flock_fork::__wrap_fork as *const ();
    assert!(!ptr.is_null());
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_cli(extra_args: &[OsString], input: Vec<u8>) -> Output {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let cwd = temp.path().join("cwd");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&cwd).unwrap();
    let mut child = OwnedChild(Some(
        Command::new(env!("CARGO_BIN_EXE_aegis-client"))
            .arg("browser-transition-witness")
            .args(extra_args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env("XDG_CACHE_HOME", &home)
            .env("XDG_DATA_HOME", &home)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn compiled witness CLI"),
    ));
    let mut stdin = child.0.as_mut().unwrap().stdin.take().unwrap();
    // Oversize input must not block the test before its child deadline; an
    // early refusal may close the pipe without consuming the request.
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "witness CLI did not terminate");
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    if let Err(error) = writer.join().expect("stdin writer panicked") {
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0, "HOME was modified");
    assert_eq!(fs::read_dir(&cwd).unwrap().count(), 0, "cwd was modified");
    output
}

fn assert_refused(extra_args: &[OsString], input: Vec<u8>, expected_stderr: &[u8]) {
    let output = run_cli(extra_args, input);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "refusal wrote stdout");
    assert_eq!(output.stderr, expected_stderr);
}

#[test]
fn early_dispatch_refuses_extra_argument() {
    // This input succeeds without the argument guard. The existing early
    // argument-refusal contract is rc1 + EMPTY stderr, before stdin parsing.
    assert_refused(
        &["extra".into()],
        signed_request(aegis_chrome_profile::active_browser_profile_id()),
        b"",
    );
}

#[test]
fn early_dispatch_refuses_config_argument() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("must-not-create-or-load.toml");
    assert_refused(
        &["--config".into(), config.clone().into()],
        signed_request(aegis_chrome_profile::active_browser_profile_id()),
        b"",
    );
    assert!(!config.exists());
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
}

#[test]
fn early_dispatch_refuses_empty_stdin() {
    assert_refused(
        &[],
        Vec::new(),
        b"browser transition witness empty input rejected\n",
    );
}

#[test]
fn early_dispatch_refuses_empty_object() {
    assert_refused(
        &[],
        b"{}".to_vec(),
        b"browser transition witness json rejected\n",
    );
}

#[test]
fn early_dispatch_refuses_oversize_stdin() {
    assert_refused(
        &[],
        padded_signed_request(128 * 1024 + 1),
        b"browser transition witness input too large\n",
    );
}

fn signed_request(id: &str) -> Vec<u8> {
    const NOW: u64 = 1_700_000_000;
    // Disposable fixture CA/key generated in memory only. No production
    // identity, fixture key files, network or wall clock dependency.
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap().pem();
    let predecessor = "ab".repeat(32);
    let successor = "cd".repeat(32);
    let statement = ProfileTransition::sign_with_browser_id(
        ca.as_bytes(),
        key.serialize_pem().as_bytes(),
        &predecessor,
        &successor,
        id,
        NOW,
        NOW + 600,
        NOW + 1,
    )
    .unwrap();
    serde_json::to_vec(&json!({
        "ca_pem": ca,
        "statement": statement,
        "observed_unix_secs": NOW + 1,
        "predecessor_bundle_sha256": predecessor,
        "successor_bundle_sha256": successor,
        "successor_browser_profile_id": id,
    }))
    .unwrap()
}

fn assert_signed_intent(id: &str, known: bool) {
    assert_signed_input(signed_request(id), known);
}

fn padded_signed_request(size: usize) -> Vec<u8> {
    let id = aegis_chrome_profile::active_browser_profile_id();
    let mut input = signed_request(id);
    let expected: Value = serde_json::from_slice(&input).unwrap();
    assert!(input.len() < size);
    input.resize(size, b' ');
    assert_eq!(input.len(), size);
    // Trailing JSON whitespace does not alter the signed binary transcript.
    // The oversized request is well formed, not a whitespace-only non-JSON.
    assert_eq!(serde_json::from_slice::<Value>(&input).unwrap(), expected);
    let _: aegis_client::browser_transition_witness::Request =
        serde_json::from_slice(&input).unwrap();
    input
}

#[test]
fn early_dispatch_accepts_valid_intent_at_exact_input_limit() {
    assert_signed_input(padded_signed_request(128 * 1024), true);
}

#[test]
fn early_dispatch_distinguishes_invalid_intent_from_json_and_size() {
    let input = signed_request(aegis_chrome_profile::active_browser_profile_id());
    let mut request: Value = serde_json::from_slice(&input).unwrap();
    request["statement"]["signature"] = json!("");
    assert_refused(
        &[],
        serde_json::to_vec(&request).unwrap(),
        b"browser transition witness intent rejected\n",
    );
}

fn assert_signed_input(input: Vec<u8>, known: bool) {
    let output = run_cli(&[], input);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "valid intent wrote stderr");
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON witness report");
    assert_eq!(
        report,
        json!({
            "schema": "aegis_browser_transition_intent_v1",
            "signature_valid": true,
            "target_in_release_catalog": known,
            "runtime_backends_available": cfg!(all(
                feature = "chrome-like-tls",
                feature = "chrome-like-quic"
            )),
            "applied": false,
            "qualified": false,
        })
    );
}

#[test]
fn early_dispatch_valid_signed_known_intent_is_not_applied() {
    assert_signed_intent(aegis_chrome_profile::active_browser_profile_id(), true);
}

#[test]
fn early_dispatch_valid_signed_unknown_intent_is_not_qualified() {
    assert_signed_intent("chrome-158-test-only", false);
}
