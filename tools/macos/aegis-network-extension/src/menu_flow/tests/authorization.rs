use super::*;

#[test]
fn a_rule_refusal_explains_itself_and_keeps_the_rule_report() {
    let rule = "authorization_rule right=dev.aegis.macos.identity-change state=inadmissible failed=password-only:absent keys=allow-root,class prompt_langs=\"\" malformed_keys=- class=user group=admin shared=false timeout=30 authenticate-user=true allow-root=false session-owner=false password-only=absent default-prompt=ours";
    let stderr = format!(
        "enroll_progress=approving\nadministrator approval required for this identity change; answer the system prompt (at most 120s)\n{rule}\nidentity_authorization_right_inadmissible\n"
    );
    let line = "enroll_result=failed stage=approval redeem=done import=not_sent staging=kept invite=kept\n";
    let mut fake = Fake::new(vec![("enroll", failed_run(67, line, &stderr))]);
    let outcome = join(
        &mut fake,
        Path::new("/x/a.aegis-invite"),
        false,
        &mut |_| {},
    );
    assert!(!outcome.ok);
    for needle in [
        "could not ask for the administrator password",
        "Trying again will not help",
        "Keep the invitation file",
        "Copy the diagnostics",
        "(code: identity_authorization_right_inadmissible) (rule: inadmissible password-only:absent)",
    ] {
        assert!(outcome.message.contains(needle), "{needle}: {}", outcome.message);
    }
    assert!(!outcome
        .message
        .contains("No administrator password was entered"));
    assert_eq!(
        outcome.events,
        vec![
            "enroll exit=67 code=identity_authorization_right_inadmissible".to_string(),
            format!("enroll {rule}"),
        ]
    );
    // A cancelled prompt keeps its words and adds no rule.
    let mut fake = Fake::new(vec![(
        "enroll",
        failed_run(67, line, "identity_authorization_cancelled\n"),
    )]);
    let outcome = join(
        &mut fake,
        Path::new("/x/a.aegis-invite"),
        false,
        &mut |_| {},
    );
    assert!(outcome
        .message
        .contains("No administrator password was entered"));
    assert!(outcome
        .message
        .ends_with("(code: identity_authorization_cancelled)"));
    assert_eq!(outcome.events.len(), 1);
    // The import says the same, without the invitation.
    let mut fake = Fake::new(vec![(
        "import --remove-source",
        failed_run(
            67,
            "",
            &format!("{rule}\nidentity_authorization_right_inadmissible\n"),
        ),
    )]);
    let outcome = import(&mut fake, Path::new("/x/dir"), true);
    assert!(outcome
        .message
        .contains("could not ask for the administrator password"));
    assert!(outcome.message.contains("nothing was changed"));
    assert!(outcome
        .message
        .ends_with("(rule: inadmissible password-only:absent)"));
    assert_eq!(outcome.events[1], format!("import --remove-source {rule}"));
    // The diagnostics report keeps the rule line, masked but whole.
    let report_line = crate::menu_diagnostics::mask(&outcome.events[1]);
    assert_eq!(report_line, outcome.events[1]);
}
