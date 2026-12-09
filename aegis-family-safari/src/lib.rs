//! Safari browser family: rules over the shared `aegis-browser-profile`
//! schema (interface v1.1) and the measured Safari 26.3.1 profile.
//!
//! The Safari ClientHello is the Apple network stack's (Safari, WKWebView
//! and URLSession send the same one), so the family is admitted only on
//! macOS and iOS, and there only as pending until the Safari user agent and
//! the iOS layers are captured. A value nobody captured is listed in the
//! profile's `not_captured` and makes the dependent call fail
//! ([`aegis_browser_profile::IdentityError::NotCaptured`]) instead of being
//! guessed.
//!
//! Module map:
//! - [`tls`]: ClientHello rules (AWS-LC built-in extension order, no ticket,
//!   ECH or ALPS, 3DES advertise-only, wire signature list = verify list plus
//!   repeats) and the TLS plan;
//! - [`quic`]: transport parameter cycle with a fixed private tail, Initial
//!   layout, and the QUIC plan;
//! - [`h2`]: SETTINGS with ID 9, `m,s,p,a`, no PRIORITY flag;
//! - [`identity`]: OS admission and request headers;
//! - [`cert_compression`]: the bounded zlib decompressor Safari's
//!   `compress_certificate` needs;
//! - `apple_native` (Apple targets, feature `apple-native`, off by default):
//!   pure logic of the native outer TLS backend
//!   (`docs/browsers/safari-apple-native-backend-design.md`).
//!
//! Plans name the fork patches they need in `required_stack_patches`; until
//! the Foundation assigns `AEGIS-PATCH-N` numbers they carry
//! [`PENDING_PATCH_PREFIX`] names that no library declares, so an apply
//! module refuses them (fail closed).

#[cfg(all(target_vendor = "apple", feature = "apple-native"))]
pub mod apple_native;
pub mod cert_compression;
pub mod codepoints;
pub mod h2;
pub mod identity;
pub mod quic;
pub mod tls;

use aegis_browser_profile::{
    BrowserProfile, ClientOs, Family, FamilyRules, H2Plan, HttpIdentity, IdentityError,
    OsAdmission, ProfileError, QuicPlan, RequestKind, TlsPlan, Transport,
};

/// The measured Safari 26.3.1 profile, byte for byte as checked in.
pub const SAFARI_26_3_1_TOML: &str = include_str!("../profiles/safari-26.3.1.toml");

/// Profiles of this family as (path, exact bytes). `qualified = false`
/// entries get an ID but stay out of the release catalog (interface v1.1).
pub const PROFILES: &[(&str, &str)] = &[(
    "aegis-family-safari/profiles/safari-26.3.1.toml",
    SAFARI_26_3_1_TOML,
)];

/// Prefix of a fork patch that has no `AEGIS-PATCH-N` number yet.
pub const PENDING_PATCH_PREFIX: &str = "AEGIS-PATCH-PENDING:";

/// Safari family rules.
pub struct SafariRules;

pub(crate) fn fail(message: impl Into<String>) -> ProfileError {
    ProfileError(format!("safari profile: {}", message.into()))
}

pub(crate) fn require(condition: bool, message: &str) -> Result<(), ProfileError> {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}

impl FamilyRules for SafariRules {
    const FAMILY: Family = Family::Safari;

    fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
        require(p.family == Family::Safari, "family is not safari")?;
        require(p.schema == 2, "Safari profiles use schema 2")?;
        require(
            p.engine_version.is_none(),
            "Safari has no separate engine version",
        )?;
        require(
            p.not_captured.iter().any(|item| item == "h3"),
            "h3 is not captured and must be listed",
        )?;
        tls::validate(&p.tls.hello, Transport::Tcp)?;
        require(
            p.tls.carrier_alpn_h2 == ["h2"] && p.tls.carrier_alpn_http11 == ["http/1.1"],
            "carrier ALPN is h2 / http/1.1",
        )?;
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
