use super::*;

// ---------------------------------------------------------------------------
// CHG-2026-11-12-24 (friend 1, AEGIS 58 on macOS 27.0.1): exit 67 is
// explained by its refusal code. A prompt that was shown and not answered
// with a password (cancelled, denied, unanswered) keeps the "try again"
// text; a rule that is not in the expected state or a failed authorization
// service showed no prompt, so trying again cannot help and the
// diagnostics are asked for; an approval macOS did not confirm may pass
// once more, then the diagnostics.

/// Exit-67 codes after which a prompt was shown (or the code is unknown).
const PROMPTED_CODES: [Option<&str>; 5] = [
    Some("identity_authorization_cancelled"),
    Some("identity_authorization_denied"),
    Some("identity_authorization_timeout"),
    Some("identity_authorization_something_new"),
    None,
];
/// Exit-67 codes of a rule that is absent, unregistrable or not in the
/// expected state: no prompt was shown.
const RULE_CODES: [&str; 3] = [
    "identity_authorization_right_inadmissible",
    "identity_authorization_right_unregistered",
    "identity_authorization_proof_rule_unexpected",
];

/// Each no-prompt code with the English and Russian words that say why.
fn no_prompt_cases() -> Vec<(&'static str, &'static str, &'static str)> {
    let mut cases: Vec<_> = RULE_CODES
        .iter()
        .map(|code| {
            (
                *code,
                "system authorization rule for Frivane is not in the expected state",
                "системное правило авторизации для Frivane на этом Mac не в ожидаемом состоянии",
            )
        })
        .collect();
    cases.push((
        "identity_authorization_unavailable",
        "the macOS authorization service failed",
        "служба авторизации macOS дала сбой",
    ));
    cases
}

/// `identity_authorization_unprovable`: the password was accepted but the
/// approval could not be proved; one more try may pass, then diagnostics.
#[test]
fn an_unconfirmed_approval_says_so_and_allows_one_more_try() {
    use crate::menu_l10n::{with, Lang};
    let code = Some("identity_authorization_unprovable");
    let join = explain::join(Some(67), code);
    for needle in [
        "The administrator password was accepted",
        "macOS did not confirm the approval",
        "so nothing was installed",
        "once more with the same file",
        "If this message comes back, keep the invitation file",
        "copy the diagnostics and send them to the person who invited you",
    ] {
        assert!(join.contains(needle), "{needle}: {join}");
    }
    assert!(!join.contains("No administrator password was entered"));
    let import = explain::import(Some(67), code);
    assert!(import.contains("nothing was changed") && import.contains("import once more"));
    assert!(!import.contains("invitation file"), "{import}");
    let ru = with(Lang::Ru, || explain::join(Some(67), code));
    for needle in [
        "Пароль администратора принят",
        "macOS не подтвердила это одобрение",
        "ничего не установлено",
        "с тем же файлом",
        "Если сообщение повторится, сохраните файл приглашения",
        "скопируйте диагностику",
    ] {
        assert!(ru.contains(needle), "{needle}: {ru}");
    }
}

#[test]
fn join_refusal_67_follows_whether_a_prompt_was_shown() {
    use crate::menu_l10n::{with, Lang};
    for code in PROMPTED_CODES {
        let text = explain::join(Some(67), code);
        assert!(
            text.contains("No administrator password was entered")
                && text.contains("again with the same file to finish"),
            "{code:?}: {text}"
        );
        let ru = with(Lang::Ru, || explain::join(Some(67), code));
        assert!(
            ru.contains("Пароль администратора не введён"),
            "{code:?}: {ru}"
        );
    }
    for (code, why, why_ru) in no_prompt_cases() {
        let text = explain::join(Some(67), Some(code));
        for needle in [
            why,
            "nothing was installed",
            "Trying again will not help",
            "Keep the invitation file",
            "Copy the diagnostics and send them to the person who invited you",
        ] {
            assert!(text.contains(needle), "{code}: {needle}: {text}");
        }
        for wrong in [
            "No administrator password was entered",
            "again with the same file",
        ] {
            assert!(!text.contains(wrong), "{code}: {wrong}: {text}");
        }
        let ru = with(Lang::Ru, || explain::join(Some(67), Some(code)));
        for needle in [
            why_ru,
            "ничего не установлено",
            "Повторять попытку бесполезно",
            "Сохраните файл приглашения",
            "Скопируйте диагностику",
        ] {
            assert!(ru.contains(needle), "{code}: {needle}: {ru}");
        }
        assert!(
            !ru.contains("Пароль администратора не введён") && !ru.contains("с тем же файлом"),
            "{code}: {ru}"
        );
    }
    // The same split for the filter and gateway rights' codes.
    for prefix in ["filter", "gateway"] {
        let inadmissible = format!("{prefix}_authorization_right_inadmissible");
        assert!(explain::join(Some(67), Some(&inadmissible)).contains("Trying again will not help"));
        let cancelled = format!("{prefix}_authorization_cancelled");
        assert!(explain::join(Some(67), Some(&cancelled)).contains("same file to finish"));
    }
}

#[test]
fn import_refusal_67_follows_whether_a_prompt_was_shown() {
    use crate::menu_l10n::{with, Lang};
    for code in PROMPTED_CODES {
        let text = explain::import(Some(67), code);
        assert!(
            text.contains("No administrator approved the import"),
            "{code:?}: {text}"
        );
    }
    for (code, why, why_ru) in no_prompt_cases() {
        let text = explain::import(Some(67), Some(code));
        for needle in [
            why,
            "nothing was changed",
            "Trying again will not help",
            "Copy the diagnostics",
        ] {
            assert!(text.contains(needle), "{code}: {needle}: {text}");
        }
        assert!(
            !text.contains("No administrator approved") && !text.contains("invitation file"),
            "{code}: {text}"
        );
        let ru = with(Lang::Ru, || explain::import(Some(67), Some(code)));
        assert!(
            ru.contains(why_ru) && ru.contains("ничего не изменено"),
            "{code}: {ru}"
        );
    }
}

#[test]
fn a_refusal_names_the_rule_report_the_host_wrote() {
    use crate::menu_l10n::{with, Lang};
    let line = "authorization_rule right=dev.aegis.macos.identity-change state=inadmissible failed=password-only:absent,shared:absent keys=class,group prompt_langs=\"\" malformed_keys=- class=user";
    let stderr = format!(
        "administrator approval required for this identity change; answer the system prompt (at most 120s)\nenroll_progress=approving\n{line}\nidentity_authorization_right_inadmissible\n"
    );
    assert_eq!(authorization_rule_line(&stderr).as_deref(), Some(line));
    // The code is still the last line's word.
    assert_eq!(
        stderr_code(&stderr).as_deref(),
        Some("identity_authorization_right_inadmissible")
    );
    assert_eq!(
        authorization_rule_line("identity_authorization_cancelled\n"),
        None
    );
    assert_eq!(authorization_rule_line("authorization_rules x\n"), None);
    // Bounded on a character boundary.
    let long = format!(
        "authorization_rule right=x failed=- default-prompt=other:{}",
        "ж".repeat(400)
    );
    let cut = authorization_rule_line(&long).unwrap();
    assert!(
        cut.len() <= RULE_LINE_MAX && cut.len() >= RULE_LINE_MAX - 1,
        "{}",
        cut.len()
    );
    // The alert names the state and the failed fields after the code.
    let message = explain::with_rule("Joining failed. (code: x)", Some(line));
    assert_eq!(
        message,
        "Joining failed. (code: x) (rule: inadmissible password-only:absent,shared:absent)"
    );
    assert_eq!(
        explain::with_rule(
            "Failed.",
            Some("authorization_rule right=r state=unregistered failed=-")
        ),
        "Failed. (rule: unregistered)"
    );
    assert_eq!(explain::with_rule("Failed.", None), "Failed.");
    assert_eq!(
        with(Lang::Ru, || explain::with_rule("Сбой.", Some(line))),
        "Сбой. (правило: inadmissible password-only:absent,shared:absent)"
    );
    // The refusal kinds, by code (the gateway writes `code:` first).
    for (code, refusal) in [
        (None, explain::Refusal::Prompted),
        (
            Some("identity_authorization_cancelled"),
            explain::Refusal::Prompted,
        ),
        (
            Some("gateway_authorization_denied"),
            explain::Refusal::Prompted,
        ),
        (
            Some("filter_authorization_timeout"),
            explain::Refusal::Prompted,
        ),
        (
            Some("identity_authorization_right_inadmissible"),
            explain::Refusal::Rule,
        ),
        (
            Some("code:gateway_authorization_right_inadmissible"),
            explain::Refusal::Rule,
        ),
        (
            Some("filter_authorization_right_unregistered"),
            explain::Refusal::Rule,
        ),
        (
            Some("identity_authorization_proof_rule_unexpected"),
            explain::Refusal::Rule,
        ),
        (
            Some("code:gateway_authorization_unavailable"),
            explain::Refusal::Service,
        ),
        (
            Some("identity_authorization_unprovable"),
            explain::Refusal::Unconfirmed,
        ),
    ] {
        assert_eq!(explain::refusal(code), refusal, "{code:?}");
    }
    let gateway = explain::no_prompt(
        explain::Approval::Gateway,
        Some("code:gateway_authorization_right_inadmissible"),
    )
    .unwrap();
    assert!(gateway.contains("nothing was changed") && !gateway.contains("invitation file"));
    assert_eq!(
        explain::no_prompt(
            explain::Approval::Gateway,
            Some("code:gateway_authorization_cancelled")
        ),
        None
    );
}
