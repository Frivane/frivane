//! Firefox HTTP identity per OS and request kind (spec §2).
//!
//! Only measured values, read from the profile: the UA of the OS it was
//! measured on, Accept per request shape, Accept-Language and
//! Accept-Encoding from `[identity]`. A UA captured from a headless run is
//! never handed out as a window's UA (v1.1b), so until a headed capture
//! exists the identity is `NotCaptured`. Windows and Linux are admitted as
//! pending; Firefox on iOS is WebKit and the Android build is not measured.
//! Values that come from the carrier's own request (origin, referer) are
//! `FromRequest`.

use aegis_browser_profile::{
    BrowserProfile, ClientOs, HttpIdentity, IdentityError, IdentityValue, OsAdmission,
    ProfileError, RequestKind, UaForm,
};

use crate::require;

pub(crate) fn allowed_on(os: ClientOs) -> OsAdmission {
    match os {
        ClientOs::Macos | ClientOs::Windows | ClientOs::Linux => OsAdmission::Pending,
        ClientOs::Android | ClientOs::Ios => OsAdmission::Refused,
    }
}

pub(crate) fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
    let id = &p.identity;
    require(id.brands.is_empty(), "Firefox sends no sec-ch-ua brands")?;
    require(!id.user_agents.is_empty(), "at least one measured UA")?;
    let token = format!("rv:{}.0) Gecko/20100101 Firefox/{}.0", id.major, id.major);
    require(
        id.user_agents.iter().all(|ua| ua.value.ends_with(&token)),
        "UA must carry the profile major as rv and Firefox version",
    )?;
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
    require(
        id.user_agents.iter().any(|ua| ua.form == UaForm::Headed)
            || p.not_captured
                .iter()
                .any(|item| item == "headed_user_agent"),
        "a headless-only UA needs headed_user_agent in not_captured",
    )?;
    require(
        id.accept_language.is_some() && id.accept_encoding.is_some(),
        "Accept-Language and Accept-Encoding are measured",
    )?;
    require(
        p.engine_version_source.is_none(),
        "Firefox has no separate engine version",
    )
}

fn fixed(items: &[(&str, &str)]) -> Vec<(String, IdentityValue)> {
    items
        .iter()
        .map(|(name, value)| {
            (
                (*name).to_owned(),
                IdentityValue::Fixed((*value).to_owned()),
            )
        })
        .collect()
}

fn from_request(name: &str) -> (String, IdentityValue) {
    (name.to_owned(), IdentityValue::FromRequest)
}

pub(crate) fn identity(
    p: &BrowserProfile,
    os: ClientOs,
    kind: RequestKind,
) -> Result<HttpIdentity, IdentityError> {
    if allowed_on(os) == OsAdmission::Refused {
        return Err(IdentityError::Incoherent("firefox_refused_on_this_os"));
    }
    let measured = p.identity.user_agents.iter().find(|ua| ua.os == os);
    let Some(ua) = measured.filter(|ua| ua.form == UaForm::Headed) else {
        return Err(IdentityError::NotCaptured {
            os,
            field: "headed_user_agent",
        });
    };
    let shape = p.http2.requests.iter().find(|shape| shape.kind == kind);
    let extra_headers = match kind {
        RequestKind::Navigation => fixed(&[
            ("upgrade-insecure-requests", "1"),
            ("sec-fetch-dest", "document"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-user", "?1"),
            ("priority", "u=0, i"),
            ("te", "trailers"),
        ]),
        RequestKind::FetchPost => [from_request("referer"), from_request("origin")]
            .into_iter()
            .chain(fixed(&[
                ("sec-fetch-dest", "empty"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-site", "same-origin"),
                ("priority", "u=4"),
                ("te", "trailers"),
            ]))
            .collect(),
        // The favicon request was captured but its shape is not in the
        // profile yet (`image_request_shape` in not_captured).
        RequestKind::Image => {
            return Err(IdentityError::NotCaptured {
                os,
                field: "image_request_shape",
            })
        }
        // CONNECT is not measured: only the UA, nothing invented.
        RequestKind::Connect => Vec::new(),
    };
    let measured_kind = shape.is_some();
    Ok(HttpIdentity {
        user_agent: ua.value.clone(),
        accept: shape.and_then(|shape| shape.accept.clone()),
        accept_language: p.identity.accept_language.clone().filter(|_| measured_kind),
        accept_encoding: p.identity.accept_encoding.clone().filter(|_| measured_kind),
        cache_control: None,
        extra_headers,
    })
}
