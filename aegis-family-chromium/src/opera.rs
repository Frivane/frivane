//! Opera 140.0.6074.18, measured 2026-11-16.

use aegis_browser_profile::{
    BrowserProfile, ClientOs, Family, FamilyRules, H2Plan, HttpIdentity, IdentityError,
    OsAdmission, ProfileError, QuicPlan, RequestKind, TlsPlan, Transport,
};

use crate::base::plans;
use crate::capture::{validate_capture, OPERA_NOT_CAPTURED, STACK_PATCHES};

pub const PROFILE_TOML: &str = include_str!("../profiles/opera-140.0.6074.18.toml");
pub const NOT_CAPTURED: &[&str] = OPERA_NOT_CAPTURED;

pub struct OperaRules;

impl FamilyRules for OperaRules {
    const FAMILY: Family = Family::Opera;

    fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
        validate_capture(p, PROFILE_TOML)
    }

    fn tls_plan(p: &BrowserProfile, t: Transport) -> TlsPlan {
        plans::tls_plan(p, t)
    }

    fn quic_plan(p: &BrowserProfile) -> QuicPlan {
        plans::quic_plan(p)
    }

    fn h2_plan(p: &BrowserProfile, kind: RequestKind) -> H2Plan {
        plans::h2_plan(p, kind)
    }

    fn identity(
        _p: &BrowserProfile,
        os: ClientOs,
        _kind: RequestKind,
    ) -> Result<HttpIdentity, IdentityError> {
        // Снят только headless UA; headed identity этим замером не подтверждена.
        Err(IdentityError::NotCaptured {
            os,
            field: "user_agent",
        })
    }

    fn allowed_on(os: ClientOs) -> OsAdmission {
        if os == ClientOs::Macos {
            OsAdmission::Pending
        } else {
            OsAdmission::Refused
        }
    }
}

pub fn load() -> Result<BrowserProfile, String> {
    crate::capture::parse(PROFILE_TOML)
}

pub fn profile_id() -> Result<String, String> {
    crate::profile_content_id(PROFILE_TOML)
}

pub fn require_id(id: &str) -> Result<(), String> {
    if id == profile_id()? {
        Ok(())
    } else {
        Err(format!("unknown browser profile {id}"))
    }
}

/// Только явно снятая форма UA; это не выпускной HttpIdentity.
pub fn captured_on(os: &str, form: &str) -> Result<String, String> {
    let profile = load()?;
    if os == "macos" && form == "headless" {
        Ok(profile.identity.user_agents[0].value.clone())
    } else {
        Err("not_captured".to_owned())
    }
}

pub fn required_stack_patches() -> &'static [&'static str] {
    STACK_PATCHES
}
