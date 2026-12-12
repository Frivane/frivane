use super::*;

#[test]
fn a_deferred_profile_tells_the_user_to_connect() {
    let text = explain::join(Some(47), Some("existing_profile_not_idle"));
    assert!(
        text.contains("identity is ready") && text.contains("Choose Connect"),
        "{text}"
    );
    assert!(text.contains("existing_profile_not_idle"));
    assert!(!text.contains("Joining failed"));
    let ru = crate::menu_l10n::with(crate::menu_l10n::Lang::Ru, || {
        explain::join(Some(47), Some("existing_profile_not_idle"))
    });
    assert!(ru.contains("готово") && ru.contains("Подключить"), "{ru}");
    assert!(ru.contains("existing_profile_not_idle"));
    assert!(!ru.contains("Присоединиться не удалось"));
}

#[test]
fn an_ownership_refusal_is_not_reported_as_joining_failed() {
    let text = explain::join(Some(2), Some("existing_provider_profile_refused"));
    assert!(text.contains("existing_provider_profile_refused"), "{text}");
    assert!(!text.starts_with("Joining failed"));
    let exact = explain::join(Some(2), Some("exact_owned_profile_required"));
    assert!(exact.contains("exact_owned_profile_required"), "{exact}");
    assert!(!exact.starts_with("Joining failed"));
}

/// "More than one" is said only when the host counted more than one.
#[test]
fn only_several_profiles_are_called_several() {
    use crate::menu_l10n::{with, Lang};
    for (lang, several, mismatch) in [
        (
            Lang::En,
            "More than one",
            "does not match your current server",
        ),
        (Lang::Ru, "Есть несколько", "не подходит к текущему серверу"),
        (
            Lang::Es,
            "Hay más de una",
            "no corresponde a su servidor actual",
        ),
    ] {
        with(lang, || {
            let many = explain::profile(Some("multiple_provider_profiles_refused"));
            assert!(many.starts_with(several), "{many}");
            let one = explain::profile(Some("exact_owned_profile_required"));
            assert!(one.contains(mismatch) && !one.contains(several), "{one}");
        });
    }
}

#[test]
fn import_refusals_are_explained() {
    assert!(
        explain::import(Some(66), Some("import_source_unexpected_entry")).contains(".DS_Store")
    );
    assert!(explain::import(Some(66), Some("import_source_not_private")).contains("Get Info"));
    assert!(explain::import(Some(67), None).contains("Nothing was changed"));
    assert!(explain::import(Some(65), Some("session_live")).starts_with("Disconnect first"));
    assert!(explain::import(None, None).contains("folder was kept"));
    assert_eq!(
        explain::with_code("Failed.", Some("x_code")),
        "Failed. (code: x_code)"
    );
}

#[test]
fn a_progress_line_names_one_join_step() {
    use crate::host_enroll::{PROGRESS, STEPS};
    let steps: Vec<_> = STEPS
        .iter()
        .map(|step| JoinStep::from_progress(&format!("{PROGRESS}{step}")))
        .collect();
    assert!(steps.iter().all(Option::is_some), "{steps:?}");
    assert_eq!(JoinStep::from_progress("enroll_progress=other"), None);
    assert_eq!(JoinStep::from_progress("contacting"), None);
}

#[test]
fn every_menu_string_has_a_russian_text() {
    use crate::menu_l10n::{with, Lang};
    let primaries = [
        Primary::Checking,
        Primary::MoveToApplications,
        Primary::NeedsApproval,
        Primary::Setup(SetupStep::ActivateExtension),
        Primary::Setup(SetupStep::UpdateExtension),
        Primary::Setup(SetupStep::TurnOnLeakGuard),
        Primary::Setup(SetupStep::ImportIdentity),
        Primary::Setup(SetupStep::AddVpnConfiguration),
        Primary::Busy(Activity::Importing),
        Primary::Disconnected,
        Primary::Connecting,
        Primary::Connected,
        Primary::Disconnecting,
        Primary::Blocked(BlockReason::Reconnecting),
        Primary::Blocked(BlockReason::StillConnecting),
        Primary::CertificateExpired { blocked: true },
        Primary::CertificateExpired { blocked: false },
        Primary::CertificateRenewing,
        Primary::ExtensionNotResponding,
    ];
    let activities = [
        Activity::Checking,
        Activity::Activating,
        Activity::EnablingGuard,
        Activity::Importing,
        Activity::Joining(JoinStep::Checking),
        Activity::Joining(JoinStep::Preparing),
        Activity::Joining(JoinStep::Contacting),
        Activity::Joining(JoinStep::Approving),
        Activity::Joining(JoinStep::Importing),
        Activity::SavingProfile,
        Activity::Connecting,
        Activity::Disconnecting,
        Activity::Stopping,
    ];
    let facets = [
        CertFacet::Unknown,
        CertFacet::Valid {
            not_before: None,
            not_after: Some(NOW + 3600),
        },
        CertFacet::Valid {
            not_before: None,
            not_after: Some(NOW + 30 * 86400),
        },
        CertFacet::Renewing {
            not_before: None,
            not_after: None,
        },
        CertFacet::Deferred {
            not_after: Some(NOW),
        },
        CertFacet::Failing {
            class: "timeout".into(),
            not_after: None,
        },
        CertFacet::Pending,
        CertFacet::Parked { not_after: None },
        CertFacet::Superseded,
        CertFacet::Expired {
            not_after: Some(NOW - 1),
        },
        CertFacet::NotYetValid,
    ];
    let mut explanations: Vec<Box<dyn Fn() -> String>> = Vec::new();
    for exit in [
        Some(0),
        Some(10),
        Some(11),
        Some(12),
        Some(13),
        Some(14),
        Some(15),
        Some(75),
        Some(99),
        None,
    ] {
        explanations.push(Box::new(move || explain::activation(exit, None)));
    }
    for error in [
        Some("peer_requirement_unsatisfied"),
        Some("provider_readiness_reply_incompatible"),
        Some("stale_aegis_provider"),
    ] {
        explanations.push(Box::new(move || explain::activation(Some(15), error)));
    }
    for outcome in [Some("ok"), Some("permission_denied"), Some("timeout"), None] {
        explanations.push(Box::new(move || explain::enable_filter(outcome)));
    }
    for (exit, code) in [
        (Some(0), None),
        (Some(66), Some("import_source_missing")),
        (Some(66), Some("import_source_not_private")),
        (Some(66), Some("import_source_unexpected_entry")),
        (Some(66), Some("import_source_symlink")),
        (Some(66), None),
        (Some(67), None),
        (Some(67), Some("identity_authorization_right_inadmissible")),
        (Some(67), Some("identity_authorization_unavailable")),
        (Some(67), Some("identity_authorization_unprovable")),
        (Some(65), Some("session_live")),
        (Some(65), None),
        (Some(69), None),
        (Some(73), None),
        (Some(74), None),
        (Some(76), None),
        (Some(77), None),
        (Some(1), None),
    ] {
        explanations.push(Box::new(move || explain::import(exit, code)));
    }
    for (exit, code) in [
        (Some(0), None),
        (Some(73), None),
        (Some(74), None),
        (Some(40), Some("invite_symlink")),
        (Some(40), Some("invite_extension_required")),
        (Some(40), Some("invite_linked")),
        (Some(40), Some("invite_missing")),
        (Some(40), Some("invite_not_canonical")),
        (Some(41), None),
        (Some(42), None),
        (Some(43), None),
        (Some(44), None),
        (Some(45), Some("enroll_certificate_expired")),
        (Some(45), Some("enroll_clock_failed")),
        (Some(45), Some("enroll_busy")),
        (Some(45), None),
        (Some(46), None),
        (Some(67), None),
        (Some(67), Some("identity_authorization_cancelled")),
        (Some(67), Some("identity_authorization_right_inadmissible")),
        (Some(67), Some("identity_authorization_right_unregistered")),
        (
            Some(67),
            Some("identity_authorization_proof_rule_unexpected"),
        ),
        (Some(67), Some("identity_authorization_unavailable")),
        (Some(67), Some("identity_authorization_unprovable")),
        (Some(69), None),
        (Some(65), None),
        (Some(75), None),
        (Some(47), Some("existing_profile_not_idle")),
        (Some(2), Some("existing_provider_profile_refused")),
        (Some(3), None),
    ] {
        explanations.push(Box::new(move || explain::join(exit, code)));
    }
    for code in [
        Some("gateway_authorization_right_inadmissible"),
        Some("gateway_authorization_unavailable"),
    ] {
        explanations.push(Box::new(move || {
            explain::no_prompt(explain::Approval::Gateway, code).unwrap()
        }));
    }
    for exit in [Some(65), Some(69), None] {
        explanations.push(Box::new(move || explain::provider(exit)));
    }
    for code in [
        Some("connect_state_refused"),
        Some("existing_profile_not_idle"),
        Some("multiple_provider_profiles_refused"),
        Some("exact_owned_profile_required"),
        Some("operation_expired"),
        Some("profile_save_failed"),
        Some("profile_relay_mismatch"),
        Some("provider_start_refused"),
        None,
    ] {
        explanations.push(Box::new(move || explain::profile(code)));
    }
    let english: Vec<String> = primaries
        .iter()
        .map(|p| p.title())
        .chain(activities.iter().map(|a| a.label().to_owned()))
        .chain(facets.iter().map(|f| f.text(NOW)))
        .chain(explanations.iter().map(|e| e()))
        .collect();
    let russian: Vec<String> = with(Lang::Ru, || {
        primaries
            .iter()
            .map(|p| p.title())
            .chain(activities.iter().map(|a| a.label().to_owned()))
            .chain(facets.iter().map(|f| f.text(NOW)))
            .chain(explanations.iter().map(|e| e()))
            .collect()
    });
    assert_eq!(english.len(), russian.len());
    for (en, ru) in english.iter().zip(&russian) {
        assert!(!cyrillic(en), "English text has Cyrillic: {en}");
        assert!(cyrillic(ru) && en != ru, "missing Russian for: {en}");
    }
    let spanish: Vec<String> = with(Lang::Es, || {
        primaries
            .iter()
            .map(|p| p.title())
            .chain(activities.iter().map(|a| a.label().to_owned()))
            .chain(facets.iter().map(|f| f.text(NOW)))
            .chain(explanations.iter().map(|e| e()))
            .collect()
    });
    for (en, es) in english.iter().zip(&spanish) {
        assert!(!cyrillic(es), "Spanish text has Cyrillic: {es}");
        assert_ne!(en, es, "missing Spanish for: {en}");
    }
    assert_eq!(
        with(Lang::Es, || derive(&ready(), NOW)).title,
        "Desconectado"
    );
    // A whole menu in Russian.
    let view = with(Lang::Ru, || derive(&ready(), NOW));
    assert_eq!(view.title, "Отключено");
    assert!(
        view.details.iter().all(|d| cyrillic(d)),
        "{:?}",
        view.details
    );
    assert_eq!(
        with(Lang::Ru, || explain::with_code("Текст", Some("code_x"))),
        "Текст (код: code_x)"
    );
}
