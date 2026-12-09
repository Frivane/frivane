//! Explicit finite POST contract; no heuristic selection or downgrade.
use crate::{Credential, KEY_HEADER};
use aegis_core::fetch_post::{FetchPostContract, FETCH_HEADER_NAMES, MAX_FETCH_BODY};
use bytes::Bytes;
use std::io;

pub(crate) const PREFIX: usize = 68;
pub(crate) const MAGIC: &[u8; 4] = b"AF01";

pub(crate) fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "browser fetch contract refused")
}

/// Preserve explicit authenticated rotation refusals without exposing other errors.
pub(crate) fn response_error(error: io::Error) -> io::Error {
    if crate::rotation_reply::refusal(&error).is_some() {
        error
    } else {
        refused()
    }
}

pub(crate) fn validate(contract: &FetchPostContract) -> io::Result<()> {
    contract.validate()?;
    let id = aegis_chrome_profile::BrowserProfileId::parse(&contract.browser_profile_id)
        .ok_or_else(refused)?;
    let profile = id.profile();
    let names: Vec<_> = std::iter::once("content-length")
        .chain(FETCH_HEADER_NAMES)
        .collect();
    if profile
        .http2
        .header_order
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        != names
    {
        return Err(refused());
    }
    let ua = match contract.value("sec-ch-ua-platform") {
        Some("\"Linux\"") => &profile.user_agent.linux,
        Some("\"macOS\"") => &profile.user_agent.macos,
        Some("\"Windows\"") => &profile.user_agent.windows,
        _ => return Err(refused()),
    };
    if contract.value("user-agent") != Some(ua.as_str()) {
        return Err(refused());
    }
    Ok(())
}

pub(crate) fn validate_client(contract: &FetchPostContract) -> io::Result<()> {
    validate(contract)?;
    let platform = if cfg!(target_os = "macos") {
        "\"macOS\""
    } else if cfg!(target_os = "windows") {
        "\"Windows\""
    } else {
        "\"Linux\""
    };
    if contract.value("sec-ch-ua-platform") != Some(platform) {
        return Err(refused());
    }
    Ok(())
}

pub(crate) fn admits<B>(
    contract: &FetchPostContract,
    request: &http::Request<B>,
    authority: &str,
) -> bool {
    let Some(length) = request
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    else {
        return false;
    };
    if !(PREFIX..=MAX_FETCH_BODY).contains(&length) || request.headers().contains_key(KEY_HEADER) {
        return false;
    }
    let Some(path) = request.uri().path_and_query() else {
        return false;
    };
    let Ok(expected) = contract.request(authority, path.as_str(), length) else {
        return false;
    };
    request.method() == expected.method()
        && request.uri() == expected.uri()
        && request.headers() == expected.headers()
}

/// Prefix authentication is checked before a frame is parsed or a session is
/// looked up. This replaces the outer header key only on the explicit route;
/// the original device TLS/registry/target policy still owns authorization.
pub(crate) fn unwrap(credential: &Credential, body: Bytes) -> io::Result<Bytes> {
    credential.open_fetch(body)
}

#[cfg(test)]
pub(crate) fn fixture() -> FetchPostContract {
    let profile = aegis_chrome_profile::chrome_stable();
    let (platform, ua) = if cfg!(target_os = "macos") {
        ("\"macOS\"", &profile.user_agent.macos)
    } else if cfg!(target_os = "windows") {
        ("\"Windows\"", &profile.user_agent.windows)
    } else {
        ("\"Linux\"", &profile.user_agent.linux)
    };
    // Synthetic test-only template. Production has NO guessed header defaults.
    let values = [
        platform,
        ua.as_str(),
        "\"Chromium\";v=\"157\"",
        "text/plain",
        "?0",
        "*/*",
        "null",
        "cross-site",
        "cors",
        "empty",
        "gzip, deflate, br, zstd",
        "en-US,en;q=0.9",
        "u=1, i",
    ];
    FetchPostContract {
        version: 1,
        browser_profile_id: aegis_chrome_profile::active_browser_profile_id().into(),
        measurement_sha256: "a".repeat(64),
        headers: FETCH_HEADER_NAMES
            .iter()
            .zip(values)
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_body_requires_the_same_private_credential_and_exact_version() {
        let key = Credential::from_private_bytes(zeroize::Zeroizing::new(vec![b'a'; 64])).unwrap();
        let wrong =
            Credential::from_private_bytes(zeroize::Zeroizing::new(vec![b'b'; 64])).unwrap();
        let encoded = key.fetch_body(Bytes::from_static(b"frame")).unwrap();
        assert_eq!(
            unwrap(&key, encoded.clone()).unwrap(),
            Bytes::from_static(b"frame")
        );
        assert!(unwrap(&wrong, encoded.clone()).is_err());
        let mut unknown = encoded.to_vec();
        unknown[3] = b'2';
        assert!(unwrap(&key, Bytes::from(unknown)).is_err());
        assert!(unwrap(&key, Bytes::from_static(b"short")).is_err());
    }

    #[test]
    fn template_is_explicit_complete_and_cannot_add_an_auth_header() {
        let contract = fixture();
        validate_client(&contract).unwrap();
        let request = contract
            .request("site.test", "/descriptor", PREFIX)
            .unwrap();
        assert!(admits(&contract, &request, "site.test"));
        let mut bad = contract.clone();
        bad.version = 2;
        assert!(validate(&bad).is_err());
        let mut bad = contract.clone();
        bad.headers[0].0 = "authorization".into();
        assert!(validate(&bad).is_err());
        let mut request = request;
        request
            .headers_mut()
            .insert(KEY_HEADER, http::HeaderValue::from_static("secret"));
        assert!(!admits(&contract, &request, "site.test"));
    }
}
