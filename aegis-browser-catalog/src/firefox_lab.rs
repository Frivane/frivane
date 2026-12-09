//! An explicit experimental client selection. Release BrowserProfileId and
//! its signed-bundle parser keep their existing qualified-only catalog.
use aegis_browser_profile::{BrowserProfile, FamilyRules};
use aegis_family_firefox::{FirefoxRules, FIREFOX_160_TOML};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const FIREFOX_160_LAB_ID: &str =
    "firefox-160.0-844501e72efdd772ed41dd52fa65f2694b2b669bee71e9ae30611cadb59a9f84";

#[derive(Clone, Debug)]
pub struct FirefoxLabSelection {
    profile: &'static BrowserProfile,
}
impl FirefoxLabSelection {
    pub fn id(&self) -> &'static str {
        FIREFOX_160_LAB_ID
    }
    pub fn profile(&self) -> &'static BrowserProfile {
        self.profile
    }
}

/// The identity and laboratory flag must both be explicit at each selection.
/// No implicit Firefox default, environment variable or release registration.
pub fn select_firefox_lab(
    id: &str,
    allow_unqualified: bool,
) -> Result<FirefoxLabSelection, &'static str> {
    if !allow_unqualified {
        return Err("unqualified browser profile requires explicit laboratory flag");
    }
    if id != FIREFOX_160_LAB_ID {
        return Err("unsupported Firefox laboratory identity");
    }
    static PROFILE: OnceLock<Result<BrowserProfile, &'static str>> = OnceLock::new();
    let profile = PROFILE
        .get_or_init(|| {
            let actual = format!(
                "firefox-160.0-{:x}",
                Sha256::digest(FIREFOX_160_TOML.as_bytes())
            );
            if actual != FIREFOX_160_LAB_ID {
                return Err("Firefox laboratory content identity changed");
            }
            let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML)
                .map_err(|_| "Firefox profile parse failed")?;
            FirefoxRules::validate(&p).map_err(|_| "Firefox family rules refused profile")?;
            if p.qualified {
                return Err("laboratory selection requires an unqualified profile");
            }
            Ok(p)
        })
        .as_ref()
        .map_err(|error| *error)?;
    Ok(FirefoxLabSelection { profile })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn firefox_lab_is_explicit_and_never_joins_release() {
        let chrome = crate::active_browser_profile_id();
        assert!(select_firefox_lab(FIREFOX_160_LAB_ID, false).is_err());
        assert!(select_firefox_lab("firefox-160.0-unknown", true).is_err());
        let selected = select_firefox_lab(FIREFOX_160_LAB_ID, true).unwrap();
        assert!(!selected.profile().qualified);
        assert_eq!(selected.id(), FIREFOX_160_LAB_ID);
        assert!(crate::BrowserProfileId::parse(selected.id()).is_none());
        assert!(crate::profile_for_selection(Some(selected.id())).is_err());
        assert_eq!(crate::active_browser_profile_id(), chrome);
        assert!(std::ptr::eq(
            crate::profile_for_selection(None).unwrap(),
            crate::chrome_stable()
        ));
    }
}
