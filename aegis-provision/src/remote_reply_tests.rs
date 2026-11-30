use super::*;

// Union of ErrorCode::parse and literal Fail/write_error codes in the installer.
// The rootless source QA checks this roster against both production tables.
const REFUSALS: &[&str] = &[
    "arch_unsupported",
    "auth_ambiguous",
    "auth_failed",
    "auth_missing",
    "authority_not_ready",
    "bad_port",
    "busy",
    "ca_algorithm",
    "certs_missing",
    "command_failed",
    "commit_applied",
    "commit_timeout",
    "confirmation_required",
    "connect_failed",
    "decision",
    "digest_mismatch",
    "disk_full",
    "empty_host",
    "empty_user",
    "enroll_failed",
    "existing_cancelled",
    "existing_choice_required",
    "firewall",
    "foreign_journal",
    "host_key_certificate",
    "host_key_mismatch",
    "host_key_rejected",
    "host_key_unconfirmed",
    "internal",
    "invite",
    "key_encrypted",
    "key_invalid",
    "key_passphrase",
    "key_unsupported",
    "lab_fault",
    "legacy_journal",
    "not_installed",
    "not_root",
    "os_unreadable",
    "os_unsupported",
    "package_arch",
    "package_hash",
    "package_invalid",
    "package_signature",
    "packages_unavailable",
    "password_invalid",
    "port_busy",
    "profile",
    "remote_failed",
    "request",
    "rollback_failed",
    "run_superseded",
    "service_not_active",
    "state_recovery_failed",
    "registry_maintenance_unavailable",
    "sudo_failed",
    "sudo_password_required",
    "sudo_required",
    "systemd_required",
    "tool_missing",
    "udp_port_busy",
    "ufw_ssh_not_allowed",
    "unmanaged_install",
    "update_profile_changed",
    "update_registry_incompatible",
    "update_rollback_failed",
    "usage",
];

const SECRET: &str = "synthetic-invitation-password-not-a-real-credential";

#[test]
fn every_completed_refusal_keeps_its_code_without_remote_details() {
    for lang in [Lang::En, Lang::Ru] {
        for code in REFUSALS.iter().copied().chain([SECRET]) {
            for detail in ["", SECRET, "timeout", "sorry"] {
                let line = serde_json::json!({"error":code,"detail":detail}).to_string();
                let error = parse_remote(line.as_bytes(), None, lang);
                assert!(
                    !error.detail.is_empty(),
                    "completed refusal lost its discriminator"
                );
                assert!(!format!("{error:?} {error}").contains(SECRET));
                let error = commit_outcome_unknown(error, lang);
                assert_eq!(
                    error.code,
                    ErrorCode::parse(code).unwrap_or(ErrorCode::RemoteFailed)
                );
                // Busy legitimately advises waiting ten minutes. Compare the
                // code's own localized text, not a substring shared by another code.
                let expected = ProvisionError::new(error.code, SERVER_REFUSED, lang);
                assert_eq!(error.detail, expected.detail);
                assert_eq!(error.to_string(), expected.to_string());
            }
        }
    }
}

#[test]
fn update_profile_changed_is_a_completed_refusal_with_its_own_advice() {
    // Old peers send free text without a phase tag. Keep the typed completed
    // refusal, but never infer that no earlier preparation writes occurred.
    let line = r#"{"error":"update_profile_changed","detail":"Read-only profile precheck required; retry from fresh facts."}"#;
    for lang in [Lang::En, Lang::Ru] {
        let error = parse_reply(1, b"", line.as_bytes(), false, None, lang).unwrap_err();
        let error = commit_outcome_unknown(error, lang);
        assert_eq!(error.code, ErrorCode::UpdateProfileChanged);
        let expected = ProvisionError::new(ErrorCode::UpdateProfileChanged, SERVER_REFUSED, lang);
        assert_eq!(error.to_string(), expected.to_string());
        let generic = ProvisionError::new(ErrorCode::RemoteFailed, SERVER_REFUSED, lang);
        assert_ne!(error.to_string(), generic.to_string());
    }
}

#[test]
fn refusal_details_are_optional_and_never_control_classification() {
    for line in [
        r#"{"error":"command_failed"}"#,
        r#"{"error":"command_failed","detail":null}"#,
        r#"{"error":"command_failed","detail":{"password":"secret"}}"#,
    ] {
        let error = commit_outcome_unknown(parse_remote(line.as_bytes(), None, Lang::En), Lang::En);
        assert_eq!(error.code, ErrorCode::RemoteFailed);
        assert!(!format!("{error:?} {error}").contains("password"));
    }
}

#[test]
fn run_remote_reply_path_preserves_refusals_on_both_streams() {
    for code in REFUSALS {
        for detail in ["", SECRET, "sorry"] {
            let line = serde_json::json!({"error":code,"detail":detail}).to_string();
            for (status, stdout, stderr) in [
                (1, b"".as_slice(), line.as_bytes()),
                (1, line.as_bytes(), b"".as_slice()),
                (0, line.as_bytes(), b"".as_slice()),
            ] {
                let error = parse_reply(status, stdout, stderr, true, None, Lang::En).unwrap_err();
                let error = commit_outcome_unknown(error, Lang::En);
                assert_eq!(
                    error.code,
                    ErrorCode::parse(code).unwrap_or(ErrorCode::RemoteFailed)
                );
                assert!(!format!("{error:?} {error}").contains(SECRET));
            }
        }
    }
}

#[test]
fn progress_only_or_truncated_protocol_reply_is_unknown() {
    for bytes in [
        b"{\"progress\":\"services\"}".as_slice(),
        b"{\"progress\":\"firewall\"}{\"progress\":\"services\"}",
        b"{\"error\":\"command_failed\",\"detail\":",
        b"diagnostic line\n{\"error\":\"invite\"",
    ] {
        let error = parse_remote(bytes, None, Lang::En);
        assert!(error.detail.is_empty());
        assert_eq!(
            commit_outcome_unknown(error, Lang::En).code,
            ErrorCode::CommitTimeout
        );
    }
}

#[test]
fn completed_nonzero_process_without_commit_evidence_is_a_fixed_failure() {
    let diagnostics = [
        String::new(),
        " \r\n\t".to_owned(),
        format!("command not found: {SECRET}"),
        format!("sudo: a password is required {SECRET}"),
        format!("Traceback before write_error: {SECRET}"),
        "timeout".to_owned(),
        "disconnect".to_owned(),
        r#"{"error":null}"#.to_owned(),
    ];
    for bytes in diagnostics
        .iter()
        .map(|s| s.as_bytes())
        .chain([b"\xff\xfe".as_slice()])
    {
        // 255 is also a legitimate completed process exit code, not proof of SSH loss.
        for status in [1, 127, 255] {
            for needs_password in [false, true] {
                let error =
                    parse_reply(status, b"", bytes, needs_password, None, Lang::En).unwrap_err();
                assert!(!error.detail.is_empty());
                let error = commit_outcome_unknown(error, Lang::En);
                assert_eq!(error.code, ErrorCode::RemoteFailed);
                assert!(!format!("{error:?} {error}").contains(SECRET));
            }
        }
    }
}

#[test]
fn diagnostic_after_an_observed_mutating_commit_stage_is_unknown() {
    for step in ["firewall", "services", "invite"] {
        let stderr = format!("{{\"progress\":\"{step}\"}}\nTraceback: {SECRET}");
        let error = parse_reply(1, b"", stderr.as_bytes(), false, None, Lang::En).unwrap_err();
        assert_eq!(
            commit_outcome_unknown(error, Lang::En).code,
            ErrorCode::CommitTimeout
        );
    }
    // Arbitrary JSON or an unrecognized progress label does not prove mutation.
    let stderr = b"{\"progress\":\"preflight\"}\ncommand not found";
    let error = parse_reply(1, b"", stderr, false, None, Lang::En).unwrap_err();
    assert_eq!(
        commit_outcome_unknown(error, Lang::En).code,
        ErrorCode::RemoteFailed
    );
}

#[test]
fn incomplete_stdout_does_not_prove_a_completed_commit() {
    for stdout in [
        b"".as_slice(),
        b"{",
        b"{\"profile_b64\":",
        br#"{"progress":"services"}"#,
    ] {
        let error = parse_reply(0, stdout, b"", false, None, Lang::Ru).unwrap_err();
        assert_eq!(
            commit_outcome_unknown(error, Lang::Ru).code,
            ErrorCode::CommitTimeout
        );
    }
    let reply = parse_reply(0, br#"{"fixture":"success"}"#, b"", false, None, Lang::En).unwrap();
    assert_eq!(reply["fixture"].as_str(), Some("success"));
}

#[test]
fn complete_but_invalid_success_reply_is_a_protocol_failure() {
    for stdout in [
        b"null".as_slice(),
        b"[]",
        br#"{"error":null}"#,
        br#"{"progress":null}"#,
        b"{]",
        b"not JSON",
    ] {
        let error = parse_reply(0, stdout, b"", false, None, Lang::En).unwrap_err();
        assert_eq!(
            commit_outcome_unknown(error, Lang::En).code,
            ErrorCode::RemoteFailed
        );
    }
}

#[test]
fn post_submission_transport_failures_are_unknown_but_pre_exec_failure_is_not() {
    // These are fixed local markers from Session::exec, never remote detail.
    for detail in [
        "",
        "timeout",
        "disconnect",
        "exec",
        "stdin",
        "eof",
        "stdout",
    ] {
        let error = ProvisionError::new(ErrorCode::RemoteFailed, detail, Lang::En);
        assert_eq!(
            commit_outcome_unknown(error, Lang::En).code,
            ErrorCode::CommitTimeout
        );
    }
    // Channel opening failed before submission; a legacy "json" marker does
    // not establish EOF/truncation and must not broaden uncertainty either.
    for detail in ["channel", "json"] {
        let error = ProvisionError::new(ErrorCode::RemoteFailed, detail, Lang::En);
        assert_eq!(
            commit_outcome_unknown(error, Lang::En).code,
            ErrorCode::RemoteFailed
        );
    }
}

#[test]
fn completed_refusal_survives_progress_and_trailing_disconnect_noise() {
    let stderr = format!(
        "{{\"progress\":\"services\"}}\n{{\"error\":\"invite\",\"detail\":\"{SECRET}\"}}\n{{\"progress\":"
    );
    let error = commit_outcome_unknown(parse_remote(stderr.as_bytes(), None, Lang::En), Lang::En);
    assert_eq!(error.code, ErrorCode::RemoteFailed);
    assert!(!format!("{error:?} {error}").contains(SECRET));
}

#[test]
fn sudo_failure_remains_specific_without_copying_stderr() {
    let stderr = format!("sudo: sorry {SECRET}");
    let error = parse_reply(1, b"", stderr.as_bytes(), true, None, Lang::En).unwrap_err();
    let error = commit_outcome_unknown(error, Lang::En);
    assert_eq!(error.code, ErrorCode::SudoFailed);
    assert!(!format!("{error:?} {error}").contains(SECRET));
}
