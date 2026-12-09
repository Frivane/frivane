//! Идентификатор точных байтов профиля и перечни отсутствующих замеров.

use sha2::{Digest, Sha256};

use aegis_browser_profile::{parse_profile, BrowserProfile, Family, FamilyRules, ProfileError};

use crate::{base::plans, edge, opera};

pub const EDGE_NOT_CAPTURED: &[&str] = &[
    "h3",
    "d6_webrtc",
    "android",
    "ios",
    "windows_clienthello",
    "linux_clienthello",
    "non_headless_user_agent",
    "windows_user_agent",
    "linux_user_agent",
    "headed_sec_ch_ua",
    "field_experiments",
    "accept_language_other_locales",
    "chromium_full_version",
];
pub const OPERA_NOT_CAPTURED: &[&str] = &[
    "h3",
    "d6_webrtc",
    "android",
    "ios",
    "windows_clienthello",
    "linux_clienthello",
    "non_headless_user_agent",
    "windows_user_agent",
    "linux_user_agent",
    "headed_sec_ch_ua",
    "field_experiments",
    "accept_language_other_locales",
    "session_resumption",
    "wire_chromium_full_version",
];

pub(crate) fn content_id(family: &str, version: &str, text: &str) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(text.as_bytes()) {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("{family}-{version}-{hex}")
}

/// Схема общая; допуск значений привязан к двум точным замерам.
pub fn parse(text: &str) -> Result<BrowserProfile, String> {
    let profile = parse_profile(text).map_err(|error| error.to_string())?;
    match profile.family {
        Family::Edge => edge::EdgeRules::validate(&profile),
        Family::Opera => opera::OperaRules::validate(&profile),
        _ => Err(ProfileError("not an Edge or Opera capture".to_owned())),
    }
    .map_err(|error| error.to_string())?;
    Ok(profile)
}

/// Сравниваем всю общую модель, включая opaque-тела и ограничения замера.
/// Порядок not_captured не имеет смысла на проводе, как и в прежней проверке.
pub(crate) fn validate_capture(p: &BrowserProfile, text: &str) -> Result<(), ProfileError> {
    let mut expected = parse_profile(text)?;
    let mut actual = p.clone();
    expected.not_captured.sort();
    actual.not_captured.sort();
    if actual != expected {
        return Err(ProfileError(
            "profile differs from the measured capture".to_owned(),
        ));
    }
    if let Some(first) = aegis_browser_profile::limits::stock_violations(p).first() {
        return Err(ProfileError(format!(
            "capture needs an unsupported stack capability: {first}"
        )));
    }
    Ok(())
}

pub(crate) const STACK_PATCHES: &[&str] = &[
    plans::PATCH_AWS_LC_CHROME,
    plans::PATCH_QUINN_CHROME_INITIAL,
    plans::PATCH_H2_CHROME_HEADERS,
];

/// Полный ID точных байтов после общей схемы и семейной проверки.
pub fn profile_content_id(text: &str) -> Result<String, String> {
    let profile = parse(text)?;
    Ok(content_id(
        profile.family.id_prefix(),
        &profile.version,
        text,
    ))
}
