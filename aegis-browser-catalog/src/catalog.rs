//! The embedded release catalog and its Chrome 157 anchor.

use std::sync::OnceLock;

use super::*;

pub(crate) const LEGACY_CHROME_PROFILE_ID: &str =
    "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9";

/// Only this checked-in entry ships. A future entry needs its own measured
/// source and independent H2 fixture before it can join the binary catalog.
pub(crate) const EMBEDDED_PROFILES: &[(&str, &str, &str, &str)] = &[(
    "../aegis-chrome-profile/chrome-stable.toml",
    PROFILE_TEXT,
    "../aegis-chrome-profile/fixtures/h2-connection-preface.hex",
    PREFACE_HEX,
)];

pub(crate) struct CatalogEntry {
    pub(crate) id: String,
    pub(crate) profile: ChromeProfile,
}

pub(crate) fn parse_catalog(entries: &[(&str, &str)]) -> Result<Vec<CatalogEntry>, String> {
    if entries.is_empty() || entries.len() > 8 {
        return Err("browser catalog entry count invalid".into());
    }
    let mut catalog: Vec<CatalogEntry> = Vec::with_capacity(entries.len());
    for (text, preface_hex) in entries {
        let profile = ChromeProfile::parse_with_fixture(text, preface_hex)?;
        if !profile.quic.transport.has_complete_recipe() {
            return Err("browser catalog entry lacks complete QUIC recipe".into());
        }
        let id = content_id_for(text, &profile);
        if catalog
            .iter()
            .any(|known| known.id == id || known.profile.measured_chrome == profile.measured_chrome)
        {
            return Err("duplicate browser catalog identity or version".into());
        }
        catalog.push(CatalogEntry { id, profile });
    }
    if catalog[0].id != LEGACY_CHROME_PROFILE_ID {
        return Err("legacy Chrome 157 catalog anchor changed".into());
    }
    Ok(catalog)
}

pub(crate) fn catalog() -> &'static [CatalogEntry] {
    static CATALOG: OnceLock<Vec<CatalogEntry>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let entries = EMBEDDED_PROFILES
            .iter()
            .map(|(_, text, _, fixture)| (*text, *fixture))
            .collect::<Vec<_>>();
        parse_release_catalog(&entries, &[])
            .expect("embedded Chrome release catalog failed validation")
    })
}

/// The checked-in Chrome stable profile. Panics if the file failed validation;
/// `build.rs` rejects that file before this can run in a normal build.
pub fn chrome_stable() -> &'static ChromeProfile {
    &catalog()[0].profile
}

/// The only measured browser identity this build can admit. The full version
/// comes from the checked-in capture; the current binary has no second entry.
pub fn active_browser_profile_id() -> &'static str {
    catalog()[0].id.as_str()
}

/// User-Agent for the host OS, taken from the profile.
pub fn user_agent() -> &'static str {
    let profile = chrome_stable();
    if cfg!(target_os = "windows") {
        profile.user_agent.windows.as_str()
    } else if cfg!(target_os = "macos") {
        profile.user_agent.macos.as_str()
    } else {
        profile.user_agent.linux.as_str()
    }
}
