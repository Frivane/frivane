//! The app's language, chosen once at start, as in the macOS menu app
//! (`menu_l10n`): English is the base and Russian follows the Windows
//! display language. `tr("English", "Русский")` picks one.

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Lang {
    #[default]
    En,
    Ru,
}

static GLOBAL: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// Tests choose a language per thread, never the process's.
    static OVERRIDE: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// The process's language (set once at start).
pub(crate) fn set(lang: Lang) {
    GLOBAL.store(u8::from(lang == Lang::Ru), Ordering::Relaxed);
}

/// The language every string is chosen in.
pub(crate) fn lang() -> Lang {
    OVERRIDE.with(Cell::get).unwrap_or_else(|| {
        if GLOBAL.load(Ordering::Relaxed) == 1 {
            Lang::Ru
        } else {
            Lang::En
        }
    })
}

/// `en` or `ru`, in the current language.
pub(crate) fn tr(en: &'static str, ru: &'static str) -> &'static str {
    match lang() {
        Lang::En => en,
        Lang::Ru => ru,
    }
}

/// Russian when the primary language of a Windows LANGID is Russian
/// (`LANG_RUSSIAN` = 0x19, any sublanguage); English otherwise.
pub(crate) fn from_langid(langid: u16) -> Lang {
    if langid & 0x3ff == 0x19 {
        Lang::Ru
    } else {
        Lang::En
    }
}

/// `--lang ru|en` on the command line.
pub(crate) fn from_arg(value: &str) -> Option<Lang> {
    match value.trim().to_ascii_lowercase().as_str() {
        "ru" => Some(Lang::Ru),
        "en" => Some(Lang::En),
        _ => None,
    }
}

/// The same language for `aegis-provision` texts and stage titles.
pub(crate) fn provision(lang: Lang) -> aegis_provision::Lang {
    match lang {
        Lang::En => aegis_provision::Lang::En,
        Lang::Ru => aegis_provision::Lang::Ru,
    }
}

/// `ru` or `en`, the value of `--lang` for aegis-winctl.
pub(crate) fn code(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Ru => "ru",
    }
}

/// Run `body` with this thread's language set (tests).
#[cfg(test)]
pub(crate) fn with<T>(lang: Lang, body: impl FnOnce() -> T) -> T {
    let previous = OVERRIDE.with(|cell| cell.replace(Some(lang)));
    let result = body();
    OVERRIDE.with(|cell| cell.set(previous));
    result
}
