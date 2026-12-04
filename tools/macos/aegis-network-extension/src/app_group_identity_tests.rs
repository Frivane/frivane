use super::*;

#[test]
fn exact_provider_role_rejects_wrong_application_or_entitlement() {
    let team = APPROVED_TEAM_ID;
    let provider = format!("{team}.{PROVIDER_BUNDLE_ID}");
    let wrong_team = "OTHER12345";
    assert!(team != wrong_team);
    assert!(exact_provider_role(team, &provider, true));
    assert!(!exact_provider_role(team, &provider, false));
    assert!(!exact_provider_role(
        team,
        &format!("{team}.{HOST_BUNDLE_ID}"),
        true
    ));
    assert!(!exact_provider_role(
        team,
        &format!("{team}.{HOST_BUNDLE_ID}.OtherTunnel"),
        true
    ));
    assert!(!exact_provider_role(wrong_team, &provider, true));
    assert!(!exact_provider_role(
        &team.to_ascii_lowercase(),
        &provider,
        true
    ));
    assert!(!exact_provider_role(
        wrong_team,
        &format!("{wrong_team}.{PROVIDER_BUNDLE_ID}"),
        true
    ));
    assert!(CurrentCodeAppGroupClaim::capture("group.OTHER12345.dev.aegis.macos").is_err());
}
