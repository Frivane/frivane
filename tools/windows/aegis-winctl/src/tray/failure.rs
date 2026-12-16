//! What the own-server window says about a failed step: the sentence of the
//! shared core, without the words that core uses only between its own parts.
use super::l10n::tr;
use aegis_provision::{ErrorCode, ProvisionError};

/// The sentence with the code at its end, the part a person can quote.
pub(crate) fn text(error: &ProvisionError) -> String {
    format!("{} ({})", sentence(error), error.code.as_str())
}

/// The sentence alone, for a form field the person can fix at once.
pub(crate) fn sentence(error: &ProvisionError) -> String {
    let missing = match (error.code, error.detail.as_str()) {
        (ErrorCode::PackageInvalid, "count") | (ErrorCode::PackageSignature, "pubkey") => Some(tr(
            "The server package is not next to Frivane. Open Frivane from its complete kit.",
            "Рядом с Frivane нет пакета сервера. Откройте Frivane из полного комплекта.",
        )),
        (ErrorCode::HostKeyUnconfirmed, "saved host key required") => Some(tr(
            "This PC has not confirmed this server's key yet. Press Install, compare the fingerprint and choose Use as is.",
            "На этом ПК ключ этого сервера ещё не подтверждён. Нажмите «Установить», сверьте отпечаток и выберите «Использовать как есть».",
        )),
        (ErrorCode::RemoteFailed, REFUSED) => Some(tr(
            "The server did not carry out this action. Press Install and choose Update, then try again.",
            "Сервер не выполнил это действие. Нажмите «Установить», выберите «Обновить» и повторите.",
        )),
        _ => None,
    };
    if let Some(text) = missing {
        return text.to_owned();
    }
    if internal(&error.detail) {
        return ProvisionError::new(error.code, "", error.lang).to_string();
    }
    error.to_string()
}

/// The core's answer when an owner action is refused or not known there.
const REFUSED: &str = "lifecycle action refused or unsupported; update signed package if needed";

/// Where the core was when it failed: English in every language, and nothing
/// a person could act on.
const PLACES: [&str; 13] = [
    "device label",
    "device name",
    "device-id",
    "hash-only invitation acknowledgement required",
    "invalid lifecycle acknowledgement",
    "invitation randomness",
    "owner action",
    "owner authentication",
    "owner request",
    "privileged facts",
    "scp-ack",
    "sudo line",
    "sudo probe failed",
];

/// One lowercase word is a mark for the program; a command, an address, a
/// unit or a system version is for the person.
fn internal(detail: &str) -> bool {
    let mark = |byte: u8| byte.is_ascii_lowercase() || byte == b'_';
    !detail.is_empty() && (detail.bytes().all(mark) || PLACES.contains(&detail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::l10n::{self, Lang};

    fn said(code: ErrorCode, detail: &str, lang: Lang) -> String {
        l10n::with(lang, || {
            text(&ProvisionError::new(code, detail, l10n::provision(lang)))
        })
    }

    /// The marks are the core's own words: a changed one must be seen here.
    #[test]
    fn the_core_still_uses_these_words() {
        let core = [
            include_str!("../../../../../aegis-provision/src/install.rs"),
            include_str!("../../../../../aegis-provision/src/install_lifecycle.rs"),
            include_str!("../../../../../aegis-provision/src/lifecycle.rs"),
            include_str!("../../../../../aegis-provision/src/lifecycle_ffi.rs"),
            include_str!("../../../../../aegis-provision/src/local_invitation.rs"),
            include_str!("../../../../../aegis-provision/src/preflight.rs"),
            include_str!("../../../../../aegis-provision/src/ssh.rs"),
        ];
        for words in PLACES.into_iter().chain([REFUSED]) {
            let quoted = format!("\"{words}\"");
            assert!(core.iter().any(|text| text.contains(&quoted)), "{words}");
        }
    }

    #[test]
    fn internal_words_stay_out_and_useful_details_stay_in() {
        for lang in [Lang::Ru, Lang::En, Lang::Es] {
            let port = said(ErrorCode::BadPort, "ssh", lang);
            assert_eq!(port, said(ErrorCode::BadPort, "", lang));
            let missing = said(ErrorCode::PackageInvalid, "count", lang);
            assert!(!missing.contains("count"), "{missing}");
            assert_ne!(missing, said(ErrorCode::PackageInvalid, "", lang));
            assert!(missing.ends_with("(package_invalid)"));
            let key = said(
                ErrorCode::HostKeyUnconfirmed,
                "saved host key required",
                lang,
            );
            assert!(!key.contains("saved host key"), "{key}");
            let sudo = said(ErrorCode::SudoFailed, "sudo probe failed", lang);
            assert_eq!(sudo, said(ErrorCode::SudoFailed, "", lang));
            let refused = said(ErrorCode::RemoteFailed, REFUSED, lang);
            assert!(!refused.contains("lifecycle"), "{refused}");
            assert_ne!(refused, said(ErrorCode::RemoteFailed, "", lang));
            assert!(said(ErrorCode::OsUnsupported, "debian 11", lang).contains("debian 11"));
            let allow = "ufw allow 22/tcp";
            assert!(said(ErrorCode::UfwSshNotAllowed, allow, lang).contains(allow));
        }
    }
}
