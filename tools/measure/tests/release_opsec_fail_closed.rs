//! Synthetic public-artifact admission regressions; no operator inventory.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn run(input: &Path, tools: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
        .args(["release-opsec-gate", "--architecture", "x86_64", "--input"])
        .arg(input)
        .args(extra)
        .env("PATH", tools)
        .output()
        .unwrap()
}

fn nm(tools: &Path, script: &str) {
    let path = tools.join("nm");
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn object(path: &Path) {
    // Deliberately minimal ELF recognition fixture; fake nm provides symbols.
    std::fs::write(path, b"\x7fELF\x02\x01\x01\0synthetic object").unwrap();
}

fn tar_gz(path: &Path, body: &[u8]) {
    let gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(path).unwrap(),
        flate2::Compression::default(),
    );
    let mut tar = tar::Builder::new(gzip);
    let mut header = tar::Header::new_gnu();
    header.set_size(body.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    tar.append_data(&mut header, "bin/synthetic-client", body)
        .unwrap();
    tar.into_inner().unwrap().finish().unwrap();
}

#[test]
fn missing_nm_refuses_without_opt_in() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client");
    object(&input);
    let out = run(&input, temp.path(), &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("required nm is unavailable"));
}

#[test]
fn unsuccessful_nm_refuses_even_with_opt_in() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client");
    object(&input);
    nm(temp.path(), "exit 23");
    let out = run(&input, temp.path(), &["--include-nm"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("required nm returned failure"));
}

#[test]
fn stalled_nm_refuses_admission() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client");
    object(&input);
    nm(temp.path(), "exec /bin/sleep 30");
    let start = std::time::Instant::now();
    let out = run(&input, temp.path(), &["--include-nm"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("required nm timed out"));
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}

#[test]
fn oversized_nm_output_refuses_admission() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client");
    object(&input);
    nm(
        temp.path(),
        "chunk=ordinary_synthetic_symbol_00000000; i=0; while [ \"$i\" -lt 10 ]; do chunk=$chunk$chunk; i=$((i+1)); done; i=0; while [ \"$i\" -lt 300 ]; do printf '%s\\n' \"$chunk\"; i=$((i+1)); done",
    );
    let out = run(&input, temp.path(), &["--include-nm"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("required nm output budget exceeded"));
}

#[test]
fn archive_member_symbols_are_mandatory_and_inspected() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client.tar.gz");
    tar_gz(&input, b"\x7fELF\x02\x01\x01\0synthetic object");
    nm(temp.path(), "printf '00000000 T fixture_private_symbol\\n'");
    let out = run(
        &input,
        temp.path(),
        &["--pattern", "fixture_private_symbol"],
    );
    assert!(!out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "FAIL");
    assert_eq!(report["hits"][0]["source"], "archive_nm");
}

#[test]
fn synthetic_disclosure_classes_refuse_with_custom_patterns_too() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client.txt");
    // Construct synthetic home inputs without placing literal home paths in source.
    let unix_home = ["/", "home/fixture-developer/work/client"].concat();
    let windows_home = ["C:\\", "Users\\fixture-developer\\work\\client"].concat();
    for body in [
        "password=fixture-only-not-a-credential",
        "https://fixture-service.internal/status",
        "http://10.23.45.67/status",
        "https://[fd12:3456:789a::42]/status",
        unix_home.as_str(),
        windows_home.as_str(),
    ] {
        std::fs::write(&input, body).unwrap();
        let out = run(&input, temp.path(), &["--pattern", "unrelated-fixture"]);
        assert!(!out.status.success(), "synthetic class escaped: {body}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(body));
    }
}

#[test]
fn clean_text_needs_no_nm_and_default_keywords_cannot_be_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("README");
    std::fs::write(&input, b"ordinary documentation 192.0.2.1 2001:db8::42").unwrap();
    assert!(run(&input, temp.path(), &[]).status.success());
    std::fs::write(&input, b"firewall").unwrap();
    assert!(
        !run(&input, temp.path(), &["--pattern", "unrelated-fixture"])
            .status
            .success()
    );
}

#[test]
fn real_executable_inside_archive_has_its_exact_symbol_scanned() {
    #[unsafe(no_mangle)]
    #[inline(never)]
    pub extern "C" fn fixture_opsec_exact_export_42() -> u32 {
        42
    }
    assert_eq!(std::hint::black_box(fixture_opsec_exact_export_42)(), 42);
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client.tar.gz");
    let executable = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    tar_gz(&input, &executable);
    let policy = temp.path().join("policy.json");
    std::fs::write(&policy, serde_json::to_vec(&serde_json::json!({
        "markers": [{"id": "exact_export_42", "class": "symbol", "literal": "fixture_opsec_exact_export_42"}]
    })).unwrap()).unwrap();
    // Use real nm from the runner, not a self-verifying fake symbol source.
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
        .args(["release-opsec-gate", "--architecture", "x86_64", "--input"])
        .arg(&input)
        .args(["--pattern", "fixture_opsec_exact_export_42"])
        .arg("--policy-json")
        .arg(&policy)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["hits"].as_array().unwrap().iter().any(|hit| {
        hit["source"] == "archive_nm" && hit["pattern"] == "fixture_opsec_exact_export_42"
    }));
    assert!(report["hits"].as_array().unwrap().iter().any(|hit| {
        hit["source"] == "archive_nm" && hit["pattern"] == "configured_symbol_exact_export_42"
    }));
}

#[test]
fn clean_object_requires_successful_nm_and_rejects_stderr_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client");
    object(&input);
    nm(temp.path(), "printf '00000000 T ordinary_symbol\\n'");
    assert!(run(&input, temp.path(), &[]).status.success());
    nm(temp.path(), "printf 'synthetic nm warning\\n' >&2; exit 0");
    assert!(!run(&input, temp.path(), &[]).status.success());
    tar_gz(&input, b"\x7fELF\x02\x01\x01\0synthetic object");
    std::fs::remove_file(temp.path().join("nm")).unwrap();
    assert!(!run(&input, temp.path(), &[]).status.success());
}

#[test]
fn additive_class_policy_uses_ids_not_sensitive_literals_in_reports() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client.txt");
    let policy = temp.path().join("policy.json");
    for (class, literal) in [
        ("credential", "fixture-opaque-value-not-a-real-secret"),
        ("private_host", "fixture-host.example.invalid"),
        ("private_ip", "2001:db8::1234"),
        ("developer_path", "/fixture-workspace/client"),
        ("symbol", "fixture_exact_export_99"),
    ] {
        std::fs::write(
            &policy,
            serde_json::to_vec(&serde_json::json!({
                "markers": [{"id": "fixture_01", "class": class, "literal": literal}]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(&input, b"ordinary").unwrap();
        let policy_text = policy.to_str().unwrap();
        let args = ["--policy-json", policy_text];
        assert!(run(&input, temp.path(), &args).status.success());
        let mut body = vec![0; 64 * 1024 - 4];
        body.extend_from_slice(literal.as_bytes());
        std::fs::write(&input, body).unwrap();
        let out = run(&input, temp.path(), &args);
        assert!(!out.status.success());
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let expected = format!("configured_{class}_fixture_01");
        assert!(report["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["pattern"] == expected));
        assert!(!String::from_utf8_lossy(&out.stdout).contains(literal));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(literal));
    }
}

#[test]
fn invalid_policy_cannot_disable_baseline_or_echo_its_value() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client.txt");
    let policy = temp.path().join("policy.json");
    std::fs::write(&input, b"ordinary").unwrap();
    for body in [
        r#"{"markers":[],"disable_defaults":true}"#,
        r#"{"markers":[{"id":"fixture","class":"fixture-secret-invalid-enum","literal":"unused"}]}"#,
        r#"{"markers":[{"id":"fixture","class":"credential","literal":""}]}"#,
    ] {
        std::fs::write(&policy, body).unwrap();
        let out = run(
            &input,
            temp.path(),
            &["--policy-json", policy.to_str().unwrap()],
        );
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("fixture-secret-invalid-enum"));
    }
    std::fs::write(&policy, r#"{"markers":[]}"#).unwrap();
    std::fs::write(&input, b"firewall").unwrap();
    assert!(!run(
        &input,
        temp.path(),
        &["--policy-json", policy.to_str().unwrap()]
    )
    .status
    .success());
}

#[test]
fn additional_synthetic_credentials_and_scoped_addresses_are_detected() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client.txt");
    for body in [
        r#"{"password":"fixture-only"}"#,
        "https://fixture-user:fixture-value@fixture.example.invalid/status",
        "[fe80::1234%fixture-interface]",
        "[::ffff:10.23.45.67]",
        "172.23.45.67",
        "192.168.45.67",
        "http://10.23.45.67:8443/status",
    ] {
        std::fs::write(&input, body).unwrap();
        let out = run(&input, temp.path(), &[]);
        assert!(
            !out.status.success(),
            "synthetic disclosure escaped: {body}"
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(body));
    }
}

#[test]
fn native_format_magic_and_extensions_cannot_bypass_required_nm() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("extensionless");
    for prefix in [
        b"\x7fELF".as_slice(),
        b"\xcf\xfa\xed\xfe".as_slice(),
        b"\xca\xfe\xba\xbf".as_slice(),
        b"MZ\0\0".as_slice(),
        b"\x64\x86\x03\0".as_slice(),
        b"!<arch>\n".as_slice(),
        b"BC\xc0\xde".as_slice(),
    ] {
        std::fs::write(&input, prefix).unwrap();
        assert!(!run(&input, temp.path(), &[]).status.success());
    }
    let library = temp.path().join("fixture.SO");
    std::fs::write(&library, b"ordinary").unwrap();
    assert!(!run(&library, temp.path(), &[]).status.success());
}

#[test]
fn thin_native_archive_is_rejected_before_nm_can_follow_external_references() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("fixture.a");
    let invoked = temp.path().join("nm-invoked");
    nm(
        temp.path(),
        &format!("printf invoked > '{}'; exit 0", invoked.display()),
    );
    std::fs::write(&input, b"!<thin>\n").unwrap();
    assert!(!run(&input, temp.path(), &[]).status.success());
    assert!(!invoked.exists());
}

#[test]
fn closed_nm_pipes_do_not_turn_a_live_tool_into_a_success() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("client");
    object(&input);
    nm(temp.path(), "exec 1>&- 2>&-; exec /bin/sleep 30");
    let start = std::time::Instant::now();
    assert!(!run(&input, temp.path(), &[]).status.success());
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}
