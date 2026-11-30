use super::*;

#[test]
fn only_hash_crosses_management_and_legacy_responses_refuse() {
    let invitation = LocalInvitation::new(Lang::En).unwrap();
    let mut request = serde_json::json!({});
    invitation.attach(&mut request);
    assert!(!request.to_string().contains(invitation.token.expose()));
    let token = invitation.finish(&request, Lang::En).unwrap();
    assert_eq!(
        request["invitation_sha256"],
        hex::encode(Sha256::digest(token.expose().as_bytes()))
    );
    for response in [
        serde_json::json!({}),
        serde_json::json!({"invitation":"legacy"}),
        serde_json::json!({"invitation_sha256":"wrong"}),
    ] {
        assert!(LocalInvitation::new(Lang::En)
            .unwrap()
            .finish(&response, Lang::En)
            .is_err());
    }
}
