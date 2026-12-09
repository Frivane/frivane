//! Chrome-only HTTP identity. Other browser families require separate modules.
//! This does not turn native gRPC/CONNECT traffic into browser fetch traffic.
use aegis_core::RelaySettings;
use http::{HeaderMap, HeaderValue};

mod android;

#[cfg(test)]
#[path = "identity/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "identity/m0_golden_tests.rs"]
mod m0_golden;

#[derive(Clone, Copy, Debug)]
enum ClientOs {
    Windows,
    Macos,
    Linux,
    Android,
    Ios,
    Unsupported,
}

fn host_os() -> ClientOs {
    match std::env::consts::OS {
        "windows" => ClientOs::Windows,
        "macos" => ClientOs::Macos,
        "linux" => ClientOs::Linux,
        "android" => ClientOs::Android,
        "ios" => ClientOs::Ios,
        _ => ClientOs::Unsupported,
    }
}

pub(super) fn chrome_coherent_user_agent(
    selected_id: Option<&str>,
) -> anyhow::Result<&'static str> {
    user_agent_for_os(selected_id, host_os())
}

fn user_agent_for_os(selected_id: Option<&str>, os: ClientOs) -> anyhow::Result<&'static str> {
    let profile =
        aegis_chrome_profile::profile_for_selection(selected_id).map_err(anyhow::Error::msg)?;
    Ok(match os {
        ClientOs::Windows => profile.user_agent.windows.as_str(),
        ClientOs::Macos => profile.user_agent.macos.as_str(),
        ClientOs::Linux => profile.user_agent.linux.as_str(),
        ClientOs::Ios => anyhow::bail!("Chrome browser TLS is not admitted on iOS"),
        // Source-derived Chromium 157 reduced mobile identity is explicitly
        // allowed; its real-capture qualification remains pending, not denied.
        ClientOs::Android => android::identity_for_profile(profile)?.user_agent.as_str(),
        ClientOs::Unsupported => anyhow::bail!("Chrome identity platform is not admitted"),
    })
}

/// HTTP identity headers forced to stay coherent with a browser-class TLS
/// ClientHello. Only identity-bearing headers are overridden — the picked
/// surface profile still governs traffic shaping (chunk size, delay, jitter),
/// so per-session packet-train diversity is preserved.
pub(super) struct BrowserHttpIdentity {
    pub(super) user_agent: &'static str,
    pub(super) accept_header: &'static str,
    pub(super) accept_language_header: Option<&'static str>,
    pub(super) cache_control_header: Option<&'static str>,
}

/// When the relay TLS backend emits a browser-class ClientHello, return the
/// HTTP identity that must ride over it so the whole stack (JA4 + User-Agent)
/// tells one coherent story. Explicit rustls keeps the existing catalog identity
/// unchanged; its known coherence problem needs a separate owner decision.
pub(super) fn browser_coherent_identity(
    settings: &RelaySettings,
) -> anyhow::Result<Option<BrowserHttpIdentity>> {
    if !settings.tls_backend.is_browser_class() {
        anyhow::ensure!(
            settings.browser_profile_id.is_none(),
            "signed browser profile requires browser TLS"
        );
        return Ok(None);
    }
    // Only the admitted Chrome catalog is implemented here. Planned browser
    // families are not aliases for Chrome and must not borrow its identity.
    Ok(Some(BrowserHttpIdentity {
        user_agent: chrome_coherent_user_agent(settings.browser_profile_id.as_deref())?,
        accept_header: "*/*",
        accept_language_header: Some("en-US,en;q=0.9"),
        cache_control_header: None,
    }))
}

// Exact low-entropy hints and same-origin POST metadata from the Chrome 157
// survey capture. Public normalized fixture and source hashes live beside the
// tests. No navigation sec-fetch-user, full-version, model or architecture hints
// were measured for this request; none are synthesized.
const CHROME_157_POST: [(&str, &str); 5] = [
    (
        "sec-ch-ua",
        "\"Chromium\";v=\"157\", \"Not-A.Brand\";v=\"99\"",
    ),
    ("sec-ch-ua-mobile", "?0"),
    ("sec-fetch-site", "same-origin"),
    ("sec-fetch-mode", "cors"),
    ("sec-fetch-dest", "empty"),
];

/// Stage all Chrome-only additions before a caller mutates its request. This
/// seam is POST-only; the capture does not justify hints on WS/MASQUE CONNECT.
pub(super) fn chrome_post_identity_headers(settings: &RelaySettings) -> anyhow::Result<HeaderMap> {
    post_headers_for_os(settings, host_os())
}

fn post_headers_for_os(settings: &RelaySettings, os: ClientOs) -> anyhow::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    if !settings.tls_backend.is_browser_class() {
        anyhow::ensure!(
            settings.browser_profile_id.is_none(),
            "signed browser profile requires browser TLS"
        );
        return Ok(headers);
    }
    user_agent_for_os(settings.browser_profile_id.as_deref(), os)?;
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        profile.user_agent.major == 157,
        "Chrome POST identity is not measured for this version"
    );
    // Platform is projected from the same existing catalog UA choice. Only
    // macOS was captured in this survey; Windows/Linux are not new captures.
    let platform = match os {
        ClientOs::Windows => Some("\"Windows\""),
        ClientOs::Macos => Some("\"macOS\""),
        ClientOs::Linux => Some("\"Linux\""),
        ClientOs::Android => None, // The source-derived fixture owns all three hints.
        _ => anyhow::bail!("Chrome POST identity platform is not admitted"),
    };
    for (name, value) in CHROME_157_POST {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if let Some(platform) = platform {
        headers.insert("sec-ch-ua-platform", HeaderValue::from_static(platform));
    } else {
        android::apply_hints(&mut headers, profile)?;
    }
    // Keep the measured same-origin metadata internally consistent: the cover
    // origin is the gRPC URI's HTTPS authority, not the TCP connect address,
    // the capture's loopback name, or a random surface's Origin. The existing
    // grpc_request_uri uses authority_host without the connect port too.
    let authority = super::relay_transport_authority(settings)?;
    let host = super::format_authority_host(&authority.authority_host);
    let origin = HeaderValue::from_str(&format!("https://{host}"))?;
    headers.insert("origin", origin);
    Ok(headers)
}
