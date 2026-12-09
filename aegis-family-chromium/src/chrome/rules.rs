//! `FamilyRules` for Chrome over the family-neutral profile. The plans carry
//! the same values the current consumers read from `ChromeProfile`; the
//! consumers move to plans in a later step, each with its own receipt.

use aegis_browser_profile::limits::stock_violations;
use aegis_browser_profile::schema::BrowserProfile;
use aegis_browser_profile::{
    ClientOs, Family, FamilyRules, H2Plan, HttpIdentity, IdentityError, IdentityValue, OsAdmission,
    ProfileError, QuicPlan, RequestKind, TlsPlan, Transport,
};

pub use crate::base::plans::{
    PATCH_AWS_LC_CHROME, PATCH_H2_CHROME_HEADERS, PATCH_QUINN_CHROME_INITIAL,
};

pub struct Chrome;

impl FamilyRules for Chrome {
    const FAMILY: Family = Family::Chrome;

    fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
        if p.family != Family::Chrome {
            return Err(ProfileError("not a Chrome profile".to_owned()));
        }
        if p.version.split('.').count() != 4 {
            return Err(ProfileError(
                "Chrome version must have four parts".to_owned(),
            ));
        }
        if p.tls.hello.x25519_shared_with_hybrid.is_none()
            && !p.is_not_captured("x25519_shared_with_hybrid")
        {
            return Err(ProfileError(
                "x25519_shared_with_hybrid is missing without not_captured".to_owned(),
            ));
        }
        let violations = stock_violations(p);
        if let Some(first) = violations.first() {
            return Err(ProfileError(format!(
                "Chrome profile needs a stack capability the Chrome patches do not provide: {first}"
            )));
        }
        Ok(())
    }

    fn tls_plan(p: &BrowserProfile, t: Transport) -> TlsPlan {
        crate::base::plans::tls_plan(p, t)
    }

    fn quic_plan(p: &BrowserProfile) -> QuicPlan {
        crate::base::plans::quic_plan(p)
    }

    fn h2_plan(p: &BrowserProfile, kind: RequestKind) -> H2Plan {
        crate::base::plans::h2_plan(p, kind)
    }

    fn identity(
        p: &BrowserProfile,
        os: ClientOs,
        kind: RequestKind,
    ) -> Result<HttpIdentity, IdentityError> {
        if kind != RequestKind::FetchPost {
            // Only the fetch POST was captured into the profile; CONNECT
            // never carries these hints.
            return Err(IdentityError::NotCaptured {
                os,
                field: "request_kind",
            });
        }
        let platform = match os {
            ClientOs::Windows => "\"Windows\"",
            ClientOs::Macos => "\"macOS\"",
            ClientOs::Linux => "\"Linux\"",
            // Android hints stay the client's source-derived rule for now.
            ClientOs::Android => {
                return Err(IdentityError::Incoherent(
                    "Chrome Android identity is the client android rule",
                ))
            }
            ClientOs::Ios => {
                return Err(IdentityError::Incoherent("Chrome is not admitted on iOS"))
            }
        };
        let user_agent = p
            .identity
            .headed_user_agent(os)
            .ok_or(IdentityError::NotCaptured {
                os,
                field: "user_agent",
            })?
            .to_owned();
        let sec_ch_ua = p
            .identity
            .sec_ch_ua()
            .ok_or(IdentityError::Incoherent("Chrome identity without brands"))?;
        let fixed =
            |name: &str, value: &str| (name.to_owned(), IdentityValue::Fixed(value.to_owned()));
        Ok(HttpIdentity {
            user_agent,
            accept: p.http2.request(kind).and_then(|s| s.accept.clone()),
            accept_language: p.identity.accept_language.clone(),
            accept_encoding: p.identity.accept_encoding.clone(),
            cache_control: None,
            extra_headers: vec![
                fixed("sec-ch-ua", &sec_ch_ua),
                fixed("sec-ch-ua-mobile", "?0"),
                fixed("sec-fetch-site", "same-origin"),
                fixed("sec-fetch-mode", "cors"),
                fixed("sec-fetch-dest", "empty"),
                fixed("sec-ch-ua-platform", platform),
                ("origin".to_owned(), IdentityValue::FromRequest),
            ],
        })
    }

    fn allowed_on(os: ClientOs) -> OsAdmission {
        match os {
            ClientOs::Windows | ClientOs::Macos | ClientOs::Linux => OsAdmission::Admitted,
            ClientOs::Android => OsAdmission::Pending,
            ClientOs::Ios => OsAdmission::Refused,
        }
    }
}
