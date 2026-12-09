//! What the Own Server window reads from a successful install result.
//!
//! The provision library returns `completion_warning` on success when the
//! invitation is already saved and a timer did not start. The window keeps
//! the ordinary success text and, when this module says so, adds a warning.
//! The raw field is never copied onto the screen: it is a fixed phrase, or
//! it is replaced by one, so a host or a secret in an unexpected value stays
//! off the alert.

use serde_json::Value;
use zeroize::Zeroizing;

use aegis_network_extension::invite_package::InvitePackage;
use aegis_network_extension::own_server_load::base64_standard_decode;

/// `aegis_provision::renewal_capability::REGISTRY_TIMER_WARNING`.
const REGISTRY_TIMER: &str =
    "invitation registered; device policy expires in one hour without the registry refresh timer";

/// `aegis_provision::renewal_capability::LEAF_AFTER_INVITE`.
const RENEWAL_TIMER: &str =
    "invitation registered; certificate renewal on the installed binary was refused; choose update";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Notice {
    /// No warning. The window keeps the ordinary success text and shows no alert.
    Absent,
    /// The registry refresh timer did not start. The invitation is saved.
    RegistryTimer,
    /// Certificate renewal on the installed binary did not start.
    RenewalTimer,
    /// A warning this window does not repeat.
    Unspecified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Alert {
    pub title_en: &'static str,
    pub title_ru: &'static str,
    pub body_en: &'static str,
    pub body_ru: &'static str,
}

const REGISTRY_ALERT: Alert = Alert {
    title_en: "The server is installed",
    title_ru: "Сервер установлен",
    body_en: "The invitation is saved. The registry refresh timer did not start, so the device policy expires in one hour. Retry the registry update and check the timer.",
    body_ru: "Приглашение сохранено. Таймер обновления реестра не включился, поэтому политика устройства истекает через час. Повторите обновление реестра и проверьте таймер.",
};

const RENEWAL_ALERT: Alert = Alert {
    title_en: "The server is installed",
    title_ru: "Сервер установлен",
    body_en: "The invitation is saved. Certificate renewal did not start. Choose Update and check the timer.",
    body_ru: "Приглашение сохранено. Обновление сертификата не запустилось. Выберите «Обновить» и проверьте таймер.",
};

const UNSPECIFIED_ALERT: Alert = Alert {
    title_en: "The server is installed",
    title_ru: "Сервер установлен",
    body_en: "The invitation is saved. One completion step still needs attention. Retry the registry update and check the timer.",
    body_ru: "Приглашение сохранено. Один завершающий шаг ещё требует внимания. Повторите обновление реестра и проверьте таймер.",
};

/// Classify `completion_warning`. A missing field, null, or a blank string
/// is [`Notice::Absent`]. Any other shape still yields a warning, and an
/// unknown object key is ignored.
pub(super) fn notice(result: &Value) -> Notice {
    match result.get("completion_warning") {
        None | Some(Value::Null) => Notice::Absent,
        Some(Value::String(text)) => classify(text),
        Some(_) => Notice::Unspecified,
    }
}

fn classify(text: &str) -> Notice {
    let text = text.trim();
    if text.is_empty() {
        return Notice::Absent;
    }
    if text == REGISTRY_TIMER {
        Notice::RegistryTimer
    } else if text == RENEWAL_TIMER {
        Notice::RenewalTimer
    } else {
        Notice::Unspecified
    }
}

/// The alert for `notice`. [`Notice::Absent`] has none: the success text stands alone.
pub(super) fn alert(notice: Notice) -> Option<Alert> {
    match notice {
        Notice::Absent => None,
        Notice::RegistryTimer => Some(REGISTRY_ALERT),
        Notice::RenewalTimer => Some(RENEWAL_ALERT),
        Notice::Unspecified => Some(UNSPECIFIED_ALERT),
    }
}

/// The `.aegis-invite` bytes for the device the install result names: its
/// profile and CA (the outer, inner and device CA are the one CA the server
/// issued, as `aegis_provision::write_outcome` writes them) and its
/// invitation. Admitted exactly as a file the person chose would be.
pub(super) fn invite_from_result(parsed: &Value) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let text = |key: &str| parsed.get(key).and_then(Value::as_str).unwrap_or("");
    let profile =
        base64_standard_decode(text("profile_b64")).ok_or("invite_bundle_member_invalid")?;
    let ca = base64_standard_decode(text("ca_pem_b64")).ok_or("invite_bundle_member_invalid")?;
    let token = Zeroizing::new(text("invitation").to_owned());
    let package = InvitePackage::new(
        text("device_id"),
        [profile, ca.clone(), ca.clone(), ca],
        token,
    )?;
    Ok(package.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shown(value: &Value) -> Option<Alert> {
        alert(notice(value))
    }

    fn hides(alert: &Alert, marker: &str) {
        let spanish =
            |text: &str| aegis_network_extension::menu_l10n::spanish(text).expect("spanish phrase");
        for text in [
            alert.title_en,
            alert.title_ru,
            alert.body_en,
            alert.body_ru,
            spanish(alert.title_en),
            spanish(alert.body_en),
        ] {
            assert!(!text.is_empty(), "{text}");
            assert!(!text.contains(marker), "{text}");
        }
    }

    #[test]
    fn a_registry_timer_warning_is_visible_and_names_the_action() {
        let parsed = json!({
            "device_id": "own-0123456789abcdef",
            "completion_warning": REGISTRY_TIMER,
        });
        let alert = shown(&parsed).expect("warning");
        assert_eq!(alert, REGISTRY_ALERT);
        assert!(alert.title_en.contains("installed"));
        assert!(alert.title_ru.contains("установлен"));
        assert!(alert.body_en.contains("Retry the registry update"));
        assert!(alert.body_en.contains("check the timer"));
        assert!(alert.body_ru.contains("Повторите обновление реестра"));
        assert!(alert.body_ru.contains("проверьте таймер"));
        let spanish = aegis_network_extension::menu_l10n::spanish(alert.body_en).expect("es");
        assert!(spanish.contains("registro"), "{spanish}");
        assert!(spanish.contains("temporizador"), "{spanish}");
        hides(&alert, REGISTRY_TIMER);
    }

    #[test]
    fn a_result_without_the_field_has_no_warning() {
        let parsed = json!({
            "device_id": "own-0123456789abcdef",
            "fingerprint": "SHA256:abc",
            "decision": "install",
        });
        assert_eq!(notice(&parsed), Notice::Absent);
        assert!(shown(&parsed).is_none());
        assert_eq!(parsed["device_id"], "own-0123456789abcdef");
    }

    #[test]
    fn an_unknown_field_does_not_change_a_result_without_a_warning() {
        let parsed = json!({
            "device_id": "own-0123456789abcdef",
            "future_field": {"note": "address-not-for-display"},
        });
        assert_eq!(notice(&parsed), Notice::Absent);
        assert!(shown(&parsed).is_none());
        assert_eq!(parsed["device_id"], "own-0123456789abcdef");
        assert_eq!(parsed["future_field"]["note"], "address-not-for-display");
    }

    #[test]
    fn an_unknown_field_beside_the_warning_still_shows_it() {
        let parsed = json!({
            "completion_warning": REGISTRY_TIMER,
            "future_field": 1,
            "device_id": "own-0123456789abcdef",
        });
        assert_eq!(shown(&parsed), Some(REGISTRY_ALERT));
        assert_eq!(parsed["device_id"], "own-0123456789abcdef");
    }

    #[test]
    fn a_renewal_warning_asks_to_choose_update_and_check_the_timer() {
        let parsed = json!({"completion_warning": RENEWAL_TIMER});
        let alert = shown(&parsed).expect("warning");
        assert_eq!(alert, RENEWAL_ALERT);
        assert!(alert.title_en.contains("installed"));
        assert!(alert.body_en.contains("Choose Update"));
        assert!(alert.body_en.contains("check the timer"));
        assert!(alert.body_ru.contains("проверьте таймер"));
        let spanish = aegis_network_extension::menu_l10n::spanish(alert.body_en).expect("es");
        assert!(spanish.contains("Actualizar"), "{spanish}");
        assert!(spanish.contains("temporizador"), "{spanish}");
        hides(&alert, RENEWAL_TIMER);
    }

    #[test]
    fn a_warning_that_is_not_a_known_phrase_is_shown_without_its_text() {
        let raw = "invitation registered; see address-not-for-display token-not-for-display";
        let parsed = json!({"completion_warning": raw});
        let alert = shown(&parsed).expect("warning");
        assert_eq!(alert, UNSPECIFIED_ALERT);
        assert!(alert.body_en.contains("Retry the registry update"));
        assert!(alert.body_en.contains("check the timer"));
        assert!(alert.title_en.contains("installed"));
        hides(&alert, "address-not-for-display");
        hides(&alert, "token-not-for-display");
        hides(&alert, raw);
    }

    #[test]
    fn a_non_string_warning_is_shown_without_its_payload() {
        let parsed = json!({
            "completion_warning": {"note": "token-not-for-display"},
            "device_id": "own-0123456789abcdef",
        });
        let alert = shown(&parsed).expect("warning");
        assert_eq!(alert, UNSPECIFIED_ALERT);
        hides(&alert, "token-not-for-display");
        assert_eq!(parsed["device_id"], "own-0123456789abcdef");
    }

    #[test]
    fn an_empty_or_null_warning_matches_a_missing_field() {
        for value in [json!(null), json!(""), json!("  \n")] {
            let parsed = json!({
                "completion_warning": value,
                "device_id": "own-0123456789abcdef",
            });
            assert_eq!(notice(&parsed), Notice::Absent);
            assert!(shown(&parsed).is_none());
            assert_eq!(parsed["device_id"], "own-0123456789abcdef");
        }
    }

    #[test]
    fn the_phrases_are_the_provision_library_phrases() {
        let source = include_str!("../../../../../../aegis-provision/src/renewal_capability.rs");
        assert!(source.contains(&format!("\"{REGISTRY_TIMER}\"")));
        assert!(source.contains(&format!("\"{RENEWAL_TIMER}\"")));
    }
}
