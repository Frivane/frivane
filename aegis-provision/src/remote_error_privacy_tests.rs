use super::*;

#[test]
fn progress_only_failure_preserves_unknown_commit_outcome_without_raw_detail() {
    for stderr in [
        b"{\"progress\":\"firewall\"}".as_slice(),
        b"{\"progress\":\"services\"}",
    ] {
        let error = parse_remote(stderr, None, Lang::En);
        assert_eq!(
            commit_outcome_unknown(error, Lang::En).code,
            ErrorCode::CommitTimeout
        );
    }
}

#[test]
fn arbitrary_child_details_and_non_json_stderr_are_never_displayed() {
    let marker = stage_dir().unwrap(); // freshly generated fixture, not a real credential
    let json = serde_json::json!({"error":"command_failed", "detail":marker}).to_string();
    for stderr in [marker.as_bytes(), json.as_bytes()] {
        let error = parse_remote(stderr, None, Lang::En);
        assert!(!format!("{error:?} {error}").contains(&marker));
    }
    let error = sudo_probe_status(1, marker.as_bytes(), "fixture-password", Lang::En).unwrap_err();
    assert!(!format!("{error:?} {error}").contains(&marker));
}
