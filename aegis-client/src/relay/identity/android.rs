//! Mobile identity allowed by the 16 November source-derived decision.
//! provenance = source-derived (chromium 157.0.8103.38 user_agent_utils.cc
//! blob bf4a8960a0d6cd2268b5a497edcdd761a1b67360), capture_pending = true.
//! Normal Android use is NOT gated on capture; qualification/readiness is.
use http::{HeaderMap, HeaderValue};
use serde::Deserialize;
use std::sync::OnceLock;

const PROVENANCE: &str = "source-derived (chromium 157.0.8103.38 user_agent_utils.cc blob bf4a8960a0d6cd2268b5a497edcdd761a1b67360)";
static SOURCE: OnceLock<Result<AndroidIdentity, String>> = OnceLock::new();

#[derive(Deserialize)]
pub(super) struct AndroidIdentity {
    major: u32,
    pub(super) user_agent: String,
    pub(super) provenance: String,
    pub(super) capture_pending: bool,
    headers: Hints,
}

#[derive(Deserialize)]
struct Hints {
    #[serde(rename = "sec-ch-ua")]
    brands: String,
    #[serde(rename = "sec-ch-ua-mobile")]
    mobile: String,
    #[serde(rename = "sec-ch-ua-platform")]
    platform: String,
}

pub(super) fn identity_for_profile(
    profile: &aegis_chrome_profile::ChromeProfile,
) -> anyhow::Result<&'static AndroidIdentity> {
    let loaded = SOURCE.get_or_init(|| {
        serde_json::from_str(include_str!("chrome157-android-source.json"))
            .map_err(|_| "embedded Android source identity is invalid".to_owned())
    });
    let identity = loaded
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    anyhow::ensure!(
        identity.major == 157 && profile.user_agent.major == identity.major,
        "Android source identity does not match the selected browser version"
    );
    // Source-only data cannot silently relabel itself as captured/qualified.
    // QA --require-capture refuses it even if the pending flag is flipped.
    anyhow::ensure!(
        identity.provenance == PROVENANCE && identity.capture_pending,
        "Android source identity provenance changed without capture review"
    );
    Ok(identity)
}

pub(super) fn apply_hints(
    headers: &mut HeaderMap,
    profile: &aegis_chrome_profile::ChromeProfile,
) -> anyhow::Result<()> {
    let identity = identity_for_profile(profile)?;
    for (name, value) in [
        ("sec-ch-ua", &identity.headers.brands),
        ("sec-ch-ua-mobile", &identity.headers.mobile),
        ("sec-ch-ua-platform", &identity.headers.platform),
    ] {
        headers.insert(name, HeaderValue::from_str(value)?);
    }
    Ok(())
}
