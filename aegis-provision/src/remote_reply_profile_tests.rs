use super::*;
use crate::text::update_profile_advice::{INCOMPATIBLE, INCOMPLETE, PREPARED};

#[test]
fn profile_reason_tags_survive_both_streams_without_becoming_unknown_outcomes() {
    for lang in [Lang::Ru, Lang::En] {
        for tag in [INCOMPATIBLE, INCOMPLETE, PREPARED] {
            let line =
                serde_json::json!({"error":"update_profile_changed","detail":tag}).to_string();
            for (status, stdout, stderr) in [
                (1, b"".as_slice(), line.as_bytes()),
                (1, line.as_bytes(), b"".as_slice()),
                (0, line.as_bytes(), b"".as_slice()),
            ] {
                let error = parse_reply(status, stdout, stderr, true, None, lang).unwrap_err();
                let error = commit_outcome_unknown(error, lang);
                assert_eq!(error.code, ErrorCode::UpdateProfileChanged);
                assert_eq!(error.detail, tag);
                assert_eq!(
                    error.to_string(),
                    ProvisionError::new(ErrorCode::UpdateProfileChanged, tag, lang).to_string()
                );
                assert!(!error.to_string().contains(tag));
            }
        }
    }
}

#[test]
fn arbitrary_profile_details_and_tags_for_other_codes_are_not_retained() {
    let secret = "synthetic-private-reply-fixture";
    for detail in [
        serde_json::Value::Null,
        serde_json::json!({"password":secret}),
        serde_json::json!(secret),
        serde_json::json!(format!("{PREPARED}:{secret}")),
    ] {
        let line =
            serde_json::json!({"error":"update_profile_changed","detail":detail}).to_string();
        for lang in [Lang::Ru, Lang::En] {
            let error = parse_reply(1, b"", line.as_bytes(), true, None, lang).unwrap_err();
            assert_eq!(error.code, ErrorCode::UpdateProfileChanged);
            assert_eq!(error.detail, SERVER_REFUSED);
            assert!(!format!("{error:?} {error}").contains(secret));
        }
    }
    let line = serde_json::json!({"error":"busy","detail":PREPARED}).to_string();
    let error = parse_remote(line.as_bytes(), None, Lang::En);
    assert_eq!(error.code, ErrorCode::Busy);
    assert_eq!(error.detail, SERVER_REFUSED);
}
