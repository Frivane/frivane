use super::*;
use crate::{error::ErrorCode, text};

fn advice(lang: Lang, detail: &str) -> String {
    text::sentence(ErrorCode::UpdateProfileChanged, lang, detail)
}

#[test]
fn incompatible_and_incomplete_profiles_require_an_explicit_compatible_path() {
    for detail in [INCOMPATIBLE, INCOMPLETE] {
        let ru = advice(Lang::Ru, detail);
        let en = advice(Lang::En, detail);
        assert!(ru.contains("не устраняет причину") && ru.contains("автоматического перехода"));
        assert!(en.contains("does not fix the cause") && en.contains("no automatic"));
        for message in [ru, en, advice(Lang::Es, detail)] {
            assert!(message.contains("P0") && message.contains("owner-update-recover"));
            assert!(!message.contains(detail));
        }
    }
}

#[test]
fn late_profile_refusal_names_possible_durable_writes_and_status_first() {
    let ru = advice(Lang::Ru, PREPARED);
    let en = advice(Lang::En, PREPARED);
    assert!(ru.contains("резервация пакета") && ru.contains("эпоха реестра"));
    assert!(en.contains("package reservation") && en.contains("registry epoch"));
    for message in [ru, en, advice(Lang::Es, PREPARED)] {
        assert!(message.contains("P0") && message.contains("own-server owner-update-status"));
        assert!(!message.contains(PREPARED));
    }
}

#[test]
fn unknown_profile_refusal_never_promises_an_unchanged_server_or_echoes_detail() {
    for detail in [
        "",
        "server refused the installer request",
        "untrusted-fixture-detail",
    ] {
        let ru = advice(Lang::Ru, detail);
        let en = advice(Lang::En, detail);
        assert!(ru.contains("этап отказа не установлен"));
        assert!(en.contains("refusal stage is unknown"));
        assert!(!ru.contains("Сервер не изменён") && !en.contains("server was not changed"));
        assert!(!ru.contains("untrusted-fixture-detail"));
        assert!(!en.contains("untrusted-fixture-detail"));
        let es = advice(Lang::Es, detail);
        assert!(es.contains("se desconoce la etapa") && es.contains("owner-update-status"));
        assert!(!es.contains("untrusted-fixture-detail"));
    }
}
