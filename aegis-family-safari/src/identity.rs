//! Safari OS admission and HTTP identity per OS and request kind.
//!
//! Only measured values. The Apple stack's ClientHello exists only on macOS
//! and iOS, so every other OS is refused before any handshake. Both Apple
//! systems are admitted as pending: Safari's own user agent and every iOS
//! value are not captured, so `identity` fails with `NotCaptured` there
//! instead of borrowing the WKWebView or a Chrome string.
//!
//! The constants below are WKWebView's values on macOS 26.3.1 (en-US). They
//! are checked against the HPACK-decoded fixtures by
//! `scripts/qa/safari-fixtures/check.py`, which reads this file.

use aegis_browser_profile::{
    BrowserProfile, ClientOs, HttpIdentity, IdentityError, IdentityValue, OsAdmission,
    ProfileError, RequestKind,
};

use crate::require;

pub const MACOS_ACCEPT_NAVIGATION: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
pub const MACOS_ACCEPT_FETCH: &str = "*/*";
pub const MACOS_ACCEPT_ENCODING: &str = "gzip, deflate, br";
/// Follows the device language list; measured on an en-US system.
pub const MACOS_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";
/// RFC 9218 priority header (no HTTP/2 PRIORITY flag).
pub const PRIORITY_NAVIGATION: &str = "u=0, i";
pub const PRIORITY_FETCH_POST: &str = "u=3, i";

pub(crate) fn allowed_on(os: ClientOs) -> OsAdmission {
    match os {
        ClientOs::Macos | ClientOs::Ios => OsAdmission::Pending,
        ClientOs::Windows | ClientOs::Linux | ClientOs::Android => OsAdmission::Refused,
    }
}

pub(crate) fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
    let id = &p.identity;
    require(id.brands.is_empty(), "Safari sends no sec-ch-ua brands")?;
    require(
        p.version.split('.').next() == Some(id.major.to_string().as_str()),
        "identity major must equal the browser major",
    )?;
    require(
        id.user_agents
            .iter()
            .all(|ua| allowed_on(ua.os) != OsAdmission::Refused),
        "UA for an OS the family refuses",
    )?;
    let version_token = format!("Version/{}.", id.major);
    require(
        id.user_agents
            .iter()
            .all(|ua| ua.value.contains(&version_token) && ua.value.contains(" Safari/")),
        "a Safari UA carries Version/<major>. and Safari/ (WKWebView strings do not)",
    )?;
    require(
        !id.user_agents.is_empty() || p.not_captured.iter().any(|f| f == "safari_user_agent"),
        "a missing Safari UA must be listed in not_captured",
    )
}

/// Headers other than the user agent and Accept* for `kind`, measured on
/// macOS. Content-type and content-length belong to the carrier's body.
pub fn request_headers(kind: RequestKind) -> Vec<(String, IdentityValue)> {
    let fixed = |name: &str, value: &str| (name.to_owned(), IdentityValue::Fixed(value.to_owned()));
    let from_request = |name: &str| (name.to_owned(), IdentityValue::FromRequest);
    match kind {
        RequestKind::Navigation => vec![
            fixed("sec-fetch-site", "none"),
            fixed("sec-fetch-dest", "document"),
            fixed("sec-fetch-mode", "navigate"),
            fixed("priority", PRIORITY_NAVIGATION),
        ],
        RequestKind::FetchPost => vec![
            fixed("sec-fetch-site", "same-origin"),
            fixed("priority", PRIORITY_FETCH_POST),
            fixed("sec-fetch-mode", "cors"),
            from_request("origin"),
            from_request("referer"),
            fixed("sec-fetch-dest", "empty"),
        ],
        RequestKind::Connect | RequestKind::Image => Vec::new(),
    }
}

pub(crate) fn identity(
    p: &BrowserProfile,
    os: ClientOs,
    kind: RequestKind,
) -> Result<HttpIdentity, IdentityError> {
    if allowed_on(os) == OsAdmission::Refused {
        return Err(IdentityError::Incoherent("safari_refused_on_this_os"));
    }
    let Some(ua) = p.identity.headed_user_agent(os) else {
        return Err(IdentityError::NotCaptured {
            os,
            field: "user_agent",
        });
    };
    if os == ClientOs::Ios {
        return Err(IdentityError::NotCaptured {
            os,
            field: "accept",
        });
    }
    if kind == RequestKind::Connect {
        return Err(IdentityError::NotCaptured {
            os,
            field: "connect_request",
        });
    }
    if kind == RequestKind::Image {
        return Err(IdentityError::NotCaptured {
            os,
            field: "image_request_shape",
        });
    }
    let accept = match kind {
        RequestKind::Navigation => MACOS_ACCEPT_NAVIGATION,
        _ => MACOS_ACCEPT_FETCH,
    };
    Ok(HttpIdentity {
        user_agent: ua.to_owned(),
        accept: Some(accept.to_owned()),
        accept_language: Some(MACOS_ACCEPT_LANGUAGE.to_owned()),
        accept_encoding: Some(MACOS_ACCEPT_ENCODING.to_owned()),
        cache_control: None,
        extra_headers: request_headers(kind),
    })
}
