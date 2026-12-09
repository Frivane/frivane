use super::{sentence, stage_title, ErrorCode, Lang, Stage};

#[test]
fn spanish_language_reaches_stages_errors_and_recovery() {
    let lang = Lang::parse("es").expect("Spanish must be supported");
    assert_eq!(
        stage_title(Stage::Checking, lang),
        "Comprobando el servidor"
    );
    assert_eq!(
        stage_title(Stage::Enrolling, lang),
        "Conectando este dispositivo"
    );
    for code in [
        ErrorCode::EmptyHost,
        ErrorCode::ConnectFailed,
        ErrorCode::Internal,
    ] {
        let es = sentence(code, lang, "");
        assert!(!es.is_empty());
        assert_ne!(es, sentence(code, Lang::Ru, ""));
        assert_ne!(es, sentence(code, Lang::En, ""));
    }
    let manual = sentence(
        ErrorCode::CommitApplied,
        lang,
        "invite_manual:reuse:device-test",
    );
    assert!(manual.contains("invitación"));
    assert!(manual.contains("aegis-server own-server devices"));
    assert!(manual.contains("--device-id=device-test"));
    for detail in [
        "profile_incompatible",
        "profile_plan_incomplete",
        "profile_prepare_started",
        "",
    ] {
        let advice = sentence(ErrorCode::UpdateProfileChanged, lang, detail);
        assert!(advice.contains("servidor") || advice.contains("perfil"));
        assert_ne!(
            advice,
            sentence(ErrorCode::UpdateProfileChanged, Lang::En, detail)
        );
    }
}
