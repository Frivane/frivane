// The commit window: before the installer's change marker a finished failure
// is exact (nothing changed, a retry is safe); after it, a reply without a
// completed result is an unknown outcome. Remote text never reaches the error.
use super::*;

// Bait for remote detail and diagnostics. It must never surface.
const BAIT: &str = "bait-remote-detail-6c1e-not-a-real-credential";
// The installer prints this line right before commit's first change.
const MARK: &str = r#"{"progress": "apply"}"#;

fn assert_private(error: &ProvisionError) {
    // The CLI prints and the app receives exactly this body; Debug/Display
    // cover any other formatting of the same value.
    let body = crate::ffi::error_json(error);
    assert!(!body.contains(BAIT), "remote detail reached the error body");
    assert!(!format!("{error:?} {error}").contains(BAIT));
}

fn commit_outcome(status: u32, stdout: &[u8], stderr: &[u8], sudo: bool) -> ProvisionError {
    let error = parse_reply(status, stdout, stderr, sudo, None, Lang::En)
        .expect_err("an unfinished or failed commit reply was accepted");
    assert_private(&error);
    let error = commit_outcome_unknown(error, Lang::En);
    assert_private(&error);
    error
}

fn after_mark(tail: &[u8]) -> Vec<u8> {
    let mut stderr = format!("{MARK}\n").into_bytes();
    stderr.extend_from_slice(tail);
    stderr
}

fn tails() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        format!("Traceback (most recent call last): {BAIT}").into_bytes(),
        format!("Killed {BAIT}\n").into_bytes(),
        b"\xff\xfe\x80".to_vec(),
        format!("{{\"progress\": \"firewall\"}}\n{BAIT}").into_bytes(),
        br#"{"progress": "#.to_vec(),
    ]
}

#[test]
fn a_finished_failure_before_the_change_marker_is_exact() {
    let diagnostics: Vec<Vec<u8>> = vec![
        Vec::new(),
        b" \r\n\t".to_vec(),
        format!("bash: python3: command not found {BAIT}").into_bytes(),
        format!("Traceback (most recent call last): {BAIT}").into_bytes(),
        b"\xff\xfe\x80".to_vec(),
    ];
    for stderr in &diagnostics {
        // 255 is also what the client records for a reported ExitSignal.
        for status in [1, 2, 127, 255] {
            for sudo in [false, true] {
                let error = commit_outcome(status, b"", stderr, sudo);
                assert_eq!(error.code, ErrorCode::RemoteFailed);
                assert_eq!(error.detail, FINISHED_FAILURE);
            }
        }
    }
}

#[test]
fn death_after_the_change_marker_without_a_result_is_unknown() {
    for tail in tails() {
        for status in [1, 2, 127, 255] {
            let error = commit_outcome(status, b"", &after_mark(&tail), false);
            assert_eq!(error.code, ErrorCode::CommitTimeout);
        }
    }
    // Earlier stderr noise does not hide the marker.
    let stderr = format!("warning: {BAIT}\n{MARK}\nTraceback");
    let error = commit_outcome(255, b"", stderr.as_bytes(), false);
    assert_eq!(error.code, ErrorCode::CommitTimeout);
}

#[test]
fn progress_only_after_the_marker_is_unknown() {
    for stderr in [
        MARK.to_owned(),
        format!("{MARK}\n{{\"progress\": \"firewall\"}}\n{{\"progress\": \"services\"}}"),
    ] {
        for status in [1, 255] {
            let error = commit_outcome(status, b"", stderr.as_bytes(), false);
            assert_eq!(error.code, ErrorCode::CommitTimeout);
        }
        let error = commit_outcome(0, b"", stderr.as_bytes(), false);
        assert_eq!(error.code, ErrorCode::CommitTimeout);
    }
}

#[test]
fn a_complete_invalid_success_reply_is_unknown_only_after_the_marker() {
    for stdout in [
        b"null".as_slice(),
        b"[]",
        br#"{"error":null}"#,
        br#"{"progress":null}"#,
        br#"{"progress":7,"ok":true}"#,
        b"{]",
        b"not JSON",
    ] {
        let error = commit_outcome(0, stdout, b"", false);
        assert_eq!(error.code, ErrorCode::RemoteFailed);
        assert_eq!(error.detail, FINISHED_FAILURE);
        // Exit 0 after the marker: the server may hold the commit while the
        // reply is unusable. Not "stopped", which would invite a blind retry.
        let error = commit_outcome(0, stdout, MARK.as_bytes(), false);
        assert_eq!(error.code, ErrorCode::CommitTimeout);
    }
    let reply = parse_reply(0, br#"{"ok":true}"#, MARK.as_bytes(), false, None, Lang::En);
    assert_eq!(reply.unwrap()["ok"], serde_json::json!(true));
}

#[test]
fn truncated_json_is_unknown_on_either_side_of_the_marker() {
    let cut = format!("{{\"error\":\"command_failed\",\"detail\":\"{BAIT}");
    for stderr in [cut.clone().into_bytes(), after_mark(cut.as_bytes())] {
        let error = commit_outcome(1, b"", &stderr, false);
        assert_eq!(error.code, ErrorCode::CommitTimeout);
    }
    let error = commit_outcome(0, b"{\"profile_b64\":\"", MARK.as_bytes(), false);
    assert_eq!(error.code, ErrorCode::CommitTimeout);
}

#[test]
fn a_completed_refusal_wins_over_the_marker_and_any_tail() {
    for tail in tails() {
        // A refusal after the marker: the server rolled back and said so.
        let mut stderr = after_mark(
            serde_json::json!({"error":"authority_not_ready","detail":BAIT})
                .to_string()
                .as_bytes(),
        );
        stderr.push(b'\n');
        stderr.extend_from_slice(&tail);
        for status in [1, 2, 255] {
            let error = commit_outcome(status, b"", &stderr, false);
            assert_eq!(error.code, ErrorCode::AuthorityNotReady);
            assert_eq!(error.detail, SERVER_REFUSED);
        }
        // A failed rollback is reported last and stays distinguishable.
        let mut stderr = after_mark(
            format!(
                "{}\n{}\n",
                serde_json::json!({"error":"authority_not_ready","detail":BAIT}),
                serde_json::json!({"error":"rollback_failed","detail":BAIT})
            )
            .as_bytes(),
        );
        stderr.extend_from_slice(&tail);
        let error = commit_outcome(2, b"", &stderr, false);
        assert_eq!(error.code, ErrorCode::RollbackFailed);
        assert_eq!(error.detail, SERVER_REFUSED);
    }
}

#[test]
fn sudo_refusal_and_missing_command_stay_exact_and_private() {
    let error = commit_outcome(1, b"", format!("sudo: sorry, {BAIT}").as_bytes(), true);
    assert_eq!(error.code, ErrorCode::SudoFailed);
    for stderr in [
        format!("sudo: a password is required {BAIT}"),
        format!("sudo: python3: command not found {BAIT}"),
    ] {
        let error = commit_outcome(1, b"", stderr.as_bytes(), true);
        assert_eq!(error.code, ErrorCode::RemoteFailed);
        assert_eq!(error.detail, FINISHED_FAILURE);
    }
}

#[test]
fn an_empty_reply_is_exact_when_finished_and_unknown_when_owed() {
    let error = commit_outcome(1, b"", b"", false);
    assert_eq!(error.code, ErrorCode::RemoteFailed);
    // Exit 0 owes a result: no stdout is an incomplete reply.
    let error = commit_outcome(0, b"", b"", false);
    assert_eq!(error.code, ErrorCode::CommitTimeout);
}
