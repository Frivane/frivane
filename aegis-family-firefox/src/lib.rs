//! Firefox family: rules over the shared `aegis-browser-profile` schema and
//! the measured Firefox profiles. NSS and neqo give Firefox a fingerprint of
//! its own: fixed TCP extension order, no GREASE, three key shares with one
//! shared X25519 key, record_size_limit, delegated credentials, three
//! certificate compressions, explicit ECH GREASE, neqo Initial layout, and
//! HTTP/2 with `m,p,a,s`, per-stream WINDOW_UPDATE and weights 41/21.
//!
//! The rules accept only what the phase-0 captures show
//! (`fixtures/`, `docs/design/firefox-fingerprint-spec.md`). Profiles stay
//! `qualified = false` until the capture campaign and fork patches land.
//!
//! Types are interface v1.1/v1.1a/v1.1b of `aegis-browser-profile`. Plans name
//! the fork capabilities they need in `required_stack_patches` with the
//! registry IDs ([`PATCH_PREFIX`]); a library that does not declare one is
//! refused before any handshake (fail closed).

#[cfg(feature = "browser-family-firefox")]
pub mod apply;
#[cfg(feature = "browser-family-firefox")]
pub mod apply_quic;
#[cfg(feature = "browser-family-firefox")]
pub mod bindings;
#[cfg(feature = "browser-family-firefox")]
pub mod cert_compression;
#[cfg(feature = "browser-family-firefox")]
mod quic_parameters;

mod h2;
mod identity;
mod quic;
mod tls;

use aegis_browser_profile::{
    BrowserProfile, ClientOs, Family, FamilyRules, H2Plan, HttpIdentity, IdentityError,
    OsAdmission, ProfileError, QuicPlan, RequestKind, TlsPlan, Transport,
};

/// Firefox 160.0, the release channel: the only profile offered.
pub const FIREFOX_160_TOML: &str = include_str!("../profiles/firefox-160.0.toml");
/// Firefox ESR 153.7.0: deferred on 2026-11-17 (ffdhe groups without support,
/// `c00a`, no QUIC v2). Kept so its rules stay checked; not offered.
pub const FIREFOX_ESR_153_TOML: &str = include_str!("../profiles/firefox-153.7.0.toml");

/// Profiles this family offers to the catalog, as (path, exact bytes).
pub const OFFERED_PROFILES: &[(&str, &str)] = &[(
    "aegis-family-firefox/profiles/firefox-160.0.toml",
    FIREFOX_160_TOML,
)];

/// Prefix of a fork capability ID in `required_stack_patches` (registry
/// v1.1b). An apply module refuses a plan whose library does not declare
/// every listed capability, so until the Foundation adds the capability
/// markers the plans fail closed.
pub const PATCH_PREFIX: &str = "AEGIS-PATCH:";

/// Fork capabilities this family needs, as named in the v1.1b registry.
pub mod patches {
    /// AWS-LC A1: ECH GREASE AEAD bit and payload length.
    pub const AWS_LC_ECH_GREASE_PARAMS: &str = "aws-lc/ech-grease-params";
    /// AWS-LC A2: client delegated_credentials (announce only).
    pub const AWS_LC_DELEGATED_CREDENTIALS: &str = "aws-lc/delegated-credentials";
    /// AWS-LC A3: explicit extension order (fixed, or shuffled with a tail).
    pub const AWS_LC_EXTENSION_ORDER: &str = "aws-lc/extension-order";
    /// AWS-LC A4: up to three key shares on one X25519 key.
    pub const AWS_LC_KEY_SHARE_GROUPS: &str = "aws-lc/key-share-groups";
    /// h2: pseudo-header order (shared with Safari).
    pub const H2_PSEUDO_HEADER_ORDER: &str = "h2/pseudo-header-order";
    /// h2: requests open on stream 3.
    pub const H2_FIRST_STREAM_ID: &str = "h2/first-stream-id";
    /// h2: HEADERS priority per request.
    pub const H2_REQUEST_PRIORITY: &str = "h2/request-priority";
    /// h2: WINDOW_UPDATE of each new stream right after its HEADERS.
    pub const H2_STREAM_WINDOW_UPDATE: &str = "h2/stream-window-update";
    /// quinn-proto Q1-Q3: neqo DCID, first packet number, first flight.
    pub const QUINN_FIREFOX_INITIAL: &str = "quinn-proto/firefox-initial";
}

pub(crate) fn capabilities(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|name| format!("{PATCH_PREFIX}{name}"))
        .collect()
}

/// Firefox family rules.
pub struct FirefoxRules;

pub(crate) fn fail(message: impl Into<String>) -> ProfileError {
    ProfileError(format!("firefox profile: {}", message.into()))
}

pub(crate) fn require(condition: bool, message: &str) -> Result<(), ProfileError> {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}

impl FamilyRules for FirefoxRules {
    const FAMILY: Family = Family::Firefox;

    fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
        require(p.family == Family::Firefox, "family is not firefox")?;
        require(p.schema == 2, "Firefox profiles use schema 2")?;
        require(
            p.engine_version.is_none(),
            "Firefox has no separate engine version",
        )?;
        require(
            p.not_captured.iter().any(|item| item == "h3"),
            "h3 is not captured and must be listed",
        )?;
        tls::validate(&p.tls.hello, Transport::Tcp)?;
        tls::validate(&p.quic.hello, Transport::Quic)?;
        quic::validate(&p.quic.transport, &p.quic.initial)?;
        h2::validate(&p.http2)?;
        identity::validate(p)
    }

    fn tls_plan(p: &BrowserProfile, t: Transport) -> TlsPlan {
        tls::plan(p, t)
    }

    fn quic_plan(p: &BrowserProfile) -> QuicPlan {
        quic::plan(p)
    }

    fn h2_plan(p: &BrowserProfile, kind: RequestKind) -> H2Plan {
        h2::plan(&p.http2, kind)
    }

    fn identity(
        p: &BrowserProfile,
        os: ClientOs,
        kind: RequestKind,
    ) -> Result<HttpIdentity, IdentityError> {
        identity::identity(p, os, kind)
    }

    fn allowed_on(os: ClientOs) -> OsAdmission {
        identity::allowed_on(os)
    }
}
