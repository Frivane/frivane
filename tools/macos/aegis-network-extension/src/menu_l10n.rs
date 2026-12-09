//! The menu app's language. English is the base. Spanish and Russian follow
//! the macOS system language (the first of the user's preferred languages,
//! which also carries a per-app language choice). Anything else stays
//! English. The menu app sets it once at start (`set(system())`); every menu
//! string is chosen through `tr` or `lang`. Host verbs keep English codes
//! and lines; only the join's administrator prompt follows Russian, and
//! stays English for every other language. Fleet approvals follow all three
//! system languages. The diagnostics report stays
//! English: it is read by the person who invited the user.
use std::{
    cell::Cell,
    sync::atomic::{AtomicU8, Ordering},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    En,
    Es,
    Ru,
}

static GLOBAL: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// Tests choose a language per thread, never the process's.
    static OVERRIDE: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// The process's language (the menu app sets it once at start).
pub fn set(lang: Lang) {
    GLOBAL.store(
        match lang {
            Lang::En => 0,
            Lang::Es => 2,
            Lang::Ru => 1,
        },
        Ordering::Relaxed,
    );
}

/// The language every menu string is chosen in.
pub fn lang() -> Lang {
    OVERRIDE
        .with(Cell::get)
        .unwrap_or_else(|| match GLOBAL.load(Ordering::Relaxed) {
            1 => Lang::Ru,
            2 => Lang::Es,
            _ => Lang::En,
        })
}

/// `en`, `es` or `ru`, in the current language. Spanish comes from the
/// phrase table. A phrase that is not in the table stays English.
pub fn tr(en: &'static str, ru: &'static str) -> &'static str {
    match lang() {
        Lang::En => en,
        Lang::Ru => ru,
        Lang::Es => crate::menu_es::spanish(en).unwrap_or(en),
    }
}

pub use crate::menu_es::spanish;

/// `lang` for an own-server request, including library errors and progress.
pub fn provision_lang() -> &'static str {
    match lang() {
        Lang::Ru => "ru",
        Lang::En => "en",
        Lang::Es => "es",
    }
}

/// A progress title returned by the provision library. Spanish replaces the
/// five English stage titles. Any other title is kept, which is the English
/// fallback.
pub fn progress_title(library_title: &str) -> String {
    if lang() != Lang::Es {
        return library_title.to_owned();
    }
    spanish(library_title).unwrap_or(library_title).to_owned()
}

pub fn local_network() -> &'static str {
    tr("Local network", "Локальная сеть")
}
pub fn reconnect_lan() -> &'static str {
    tr("Reconnect to apply?", "Переподключиться, чтобы применить?")
}

/// The language of the user's first preferred language (`ru`, `ru-RU`,
/// `es_MX`, any case): Russian or Spanish. Anything else, including an
/// empty list, is English.
pub fn from_preferred<S: AsRef<str>>(languages: &[S]) -> Lang {
    let Some(first) = languages.first() else {
        return Lang::En;
    };
    let first = first.as_ref().trim().to_ascii_lowercase();
    let primary = first.split(['-', '_']).next().unwrap_or("");
    match primary {
        "ru" => Lang::Ru,
        "es" => Lang::Es,
        _ => Lang::En,
    }
}

/// The macOS system language (`NSLocale.preferredLanguages`).
#[cfg(target_os = "macos")]
pub fn system() -> Lang {
    let languages: Vec<String> = objc2_foundation::NSLocale::preferredLanguages()
        .iter()
        .map(|language| language.to_string())
        .collect();
    from_preferred(&languages)
}

/// Run `body` with `lang` as this thread's language (tests).
#[cfg(test)]
pub(crate) fn with<T>(lang: Lang, body: impl FnOnce() -> T) -> T {
    let before = OVERRIDE.with(|cell| cell.replace(Some(lang)));
    let result = body();
    OVERRIDE.with(|cell| cell.set(before));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v13_local_network_and_confirmation_are_localized() {
        assert_eq!(with(Lang::En, local_network), "Local network");
        assert_eq!(with(Lang::Ru, local_network), "Локальная сеть");
        assert_eq!(with(Lang::Es, local_network), "Red local");
        assert_eq!(
            with(Lang::Ru, reconnect_lan),
            "Переподключиться, чтобы применить?"
        );
        assert_eq!(with(Lang::Es, reconnect_lan), "¿Reconectar para aplicar?");
    }

    #[test]
    fn spanish_follows_the_first_preferred_language_only() {
        assert_eq!(from_preferred(&["es-ES", "en-US"]), Lang::Es);
        assert_eq!(from_preferred(&["es"]), Lang::Es);
        assert_eq!(from_preferred(&["ES_MX"]), Lang::Es);
        assert_eq!(from_preferred(&["es-419"]), Lang::Es);
        assert_eq!(from_preferred(&["en-ES", "es-ES"]), Lang::En);
        assert_eq!(from_preferred(&["spa"]), Lang::En);
    }

    #[test]
    fn an_unknown_phrase_in_spanish_falls_back_to_english() {
        assert_eq!(
            with(Lang::Es, || tr("not a window phrase", "нет")),
            "not a window phrase"
        );
        assert_eq!(with(Lang::Es, || tr("Connect", "Подключить")), "Conectar");
        assert_eq!(with(Lang::Ru, || tr("Connect", "Подключить")), "Подключить");
    }

    #[test]
    fn spanish_progress_and_requests_use_spanish() {
        assert_eq!(
            with(Lang::Es, || progress_title("Connecting")),
            "Conectando"
        );
        assert_eq!(
            with(Lang::Es, || progress_title("Checking the server")),
            "Comprobando el servidor"
        );
        assert_eq!(
            with(Lang::Es, || progress_title("Configuring protection")),
            "Configurando la protección"
        );
        assert_eq!(
            with(Lang::Es, || progress_title("Connecting this device")),
            "Conectando este dispositivo"
        );
        assert_eq!(
            with(Lang::Es, || progress_title("Installing")),
            "Instalando"
        );
        assert_eq!(
            with(Lang::Es, || progress_title("Подключаемся")),
            "Подключаемся"
        );
        assert_eq!(
            with(Lang::Ru, || progress_title("Подключаемся")),
            "Подключаемся"
        );
        assert_eq!(provision_lang(), "en");
        assert_eq!(with(Lang::Ru, provision_lang), "ru");
        assert_eq!(with(Lang::Es, provision_lang), "es");
    }

    #[test]
    fn russian_follows_the_first_preferred_language_only() {
        assert_eq!(from_preferred(&["ru-RU", "en-US"]), Lang::Ru);
        assert_eq!(from_preferred(&["ru"]), Lang::Ru);
        assert_eq!(from_preferred(&["RU_ru"]), Lang::Ru);
        assert_eq!(from_preferred(&["en-RU", "ru-RU"]), Lang::En);
        assert_eq!(from_preferred(&["uk-UA"]), Lang::En);
        assert_eq!(from_preferred(&["rus"]), Lang::En);
        assert_eq!(from_preferred::<&str>(&[]), Lang::En);
    }

    #[test]
    fn a_thread_override_never_leaks() {
        assert_eq!(lang(), Lang::En);
        assert_eq!(with(Lang::Ru, || tr("Connect", "Подключить")), "Подключить");
        assert_eq!(with(Lang::Es, || tr("Connect", "Подключить")), "Conectar");
        assert_eq!(tr("Connect", "Подключить"), "Connect");
        // The system query answers on the build host (any language).
        let _ = system();
    }
}

#[path = "menu_fleet_l10n.rs"]
pub mod fleet;
