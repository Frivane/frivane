use super::*;

#[test]
fn invitation_is_taken_from_the_request_without_outer_whitespace() {
    let raw = br#"{"ubus_rpc_session":"0","invitation":"  {\"a\":1}\n"}"#;
    assert_eq!(
        invitation(raw).ok().unwrap().as_slice(),
        br#"{"a":1}"#.as_slice()
    );
}

#[test]
fn bad_requests_are_refused_without_echoing_them() {
    let marker = "PRIVATE-TEST-MARKER";
    for raw in [
        marker.to_owned(),
        "{}".into(),
        r#"{"invitation":"   "}"#.into(),
        r#"{"invitation":1}"#.into(),
        format!(r#"{{"other":"{marker}"}}"#),
    ] {
        let refusal = invitation(raw.as_bytes()).err().unwrap();
        assert_eq!(refusal.code, "invalid");
        assert!(!refusal.detail.contains(marker));
    }
}

#[test]
fn direct_access_needs_a_literal_true() {
    assert!(confirmed(
        br#"{"allow_direct":true,"ubus_rpc_session":"0"}"#
    ));
    for raw in [
        br#"{}"#.as_slice(),
        br#"{"allow_direct":false}"#,
        br#"{"allow_direct":"true"}"#,
        br#"{"allow_direct":1}"#,
        b"",
    ] {
        assert!(!confirmed(raw));
        assert_eq!(disable(raw).err().unwrap().code, "confirm");
    }
}
