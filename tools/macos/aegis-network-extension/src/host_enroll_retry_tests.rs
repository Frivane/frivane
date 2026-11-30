use super::*;

/// The profile step runs only after the import has committed, so the
/// identity is present. A later enroll without `--replace-identity` stops
/// in precheck and does not stage or redeem another invitation.
#[test]
fn a_retry_after_the_profile_step_does_not_pass_precheck() {
    let now = 1_800_000_000;
    let present = ProviderView {
        identity_present: true,
        cert_state: Some("valid".into()),
        not_after: Some(now + 3600),
        session_phase: "none".into(),
        ..ProviderView::default()
    };
    assert_eq!(
        precheck(&present, false, now),
        Err(Failure::IdentityPresent)
    );
    assert_eq!(precheck(&present, true, now), Ok(()));
}
