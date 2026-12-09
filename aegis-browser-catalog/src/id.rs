//! Content-addressed browser profile identity and signed selection.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use super::*;

/// Bind both the measured full browser version and exact transport-profile
/// bytes. H2 preface bytes are checked against those same TOML fields at build
/// time. WebRTC/DTLS is separate and is not admitted by this catalog yet.
pub fn browser_profile_content_id(text: &str) -> Result<String, String> {
    let parsed = ChromeProfile::parse(text)?;
    Ok(content_id_for(text, &parsed))
}

/// Compute a candidate profile ID after validating its own measured H2
/// connection preface and complete QUIC recipe. This does not add the ID to
/// the embedded catalog or make it selectable by a signed release bundle.
/// The caller must supply the independently measured fixture for these exact
/// profile bytes; the fixed Chrome 157 fixture is not assumed.
pub fn browser_profile_content_id_with_fixture(
    text: &str,
    fixture: &str,
) -> Result<String, String> {
    let parsed = ChromeProfile::parse_with_fixture(text, fixture)?;
    if !parsed.quic.transport.has_complete_recipe() {
        return Err("browser profile lacks complete QUIC recipe".into());
    }
    Ok(content_id_for(text, &parsed))
}

pub(crate) fn content_id_for(text: &str, parsed: &ChromeProfile) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut result = format!("chrome-{}-", parsed.measured_chrome);
    for byte in digest {
        use std::fmt::Write;
        write!(&mut result, "{byte:02x}").expect("write to String");
    }
    result
}

/// A build-supported transport profile identity for signed selection.
/// An unrecognized identity never falls back to the current Chrome profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserProfileId(String);

impl BrowserProfileId {
    pub fn parse(value: &str) -> Option<Self> {
        Self::parse_in_catalog(value, catalog())
    }

    pub(crate) fn parse_in_catalog(value: &str, entries: &[CatalogEntry]) -> Option<Self> {
        entries
            .iter()
            .any(|entry| entry.id == value)
            .then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn profile(&self) -> &'static ChromeProfile {
        self.profile_in_catalog(catalog())
            .expect("BrowserProfileId constructed from the embedded catalog")
    }

    pub(crate) fn profile_in_catalog<'a>(
        &self,
        entries: &'a [CatalogEntry],
    ) -> Option<&'a ChromeProfile> {
        entries
            .iter()
            .find(|entry| entry.id == self.0)
            .map(|entry| &entry.profile)
    }
}

/// Resolve the authenticated selection for a wire builder. Older bundles
/// carry no ID and keep the only measured entry. An explicit unknown ID must
/// fail before any connector or packet builder can silently use Chrome 157.
pub fn profile_for_selection(
    selected_id: Option<&str>,
) -> Result<&'static ChromeProfile, &'static str> {
    match selected_id {
        None => Ok(chrome_stable()),
        Some(id) => BrowserProfileId::parse(id)
            .map(|selected| selected.profile())
            .ok_or("unsupported browser profile identity"),
    }
}

impl Serialize for BrowserProfileId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for BrowserProfileId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).ok_or_else(|| {
            <D::Error as serde::de::Error>::custom("unsupported browser profile identity")
        })
    }
}
