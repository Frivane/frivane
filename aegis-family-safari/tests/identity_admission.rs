//! Safari is admitted (pending) on macOS and iOS only; elsewhere identity is
//! `Incoherent`, never another family. On Apple systems identity fails on
//! what was not captured.
mod common;

use aegis_browser_profile::{
    ClientOs, FamilyRules, IdentityError, IdentityValue, OsAdmission, RequestKind, UaForm,
    UserAgent,
};
use aegis_family_safari::identity::request_headers;
use aegis_family_safari::SafariRules;
use common::profile;

const ALL: [ClientOs; 5] = [
    ClientOs::Macos,
    ClientOs::Ios,
    ClientOs::Windows,
    ClientOs::Linux,
    ClientOs::Android,
];

#[test]
fn only_apple_systems_are_admitted_and_only_as_pending() {
    for os in ALL {
        let apple = matches!(os, ClientOs::Macos | ClientOs::Ios);
        let expected = if apple {
            OsAdmission::Pending
        } else {
            OsAdmission::Refused
        };
        assert_eq!(SafariRules::allowed_on(os), expected, "{os:?}");
    }
}

#[test]
fn identity_is_incoherent_off_apple() {
    for os in [ClientOs::Windows, ClientOs::Linux, ClientOs::Android] {
        for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
            assert_eq!(
                SafariRules::identity(&profile(), os, kind),
                Err(IdentityError::Incoherent("safari_refused_on_this_os"))
            );
        }
    }
}

/// Safari's user agent was never captured; the WKWebView string is not used.
#[test]
fn identity_refuses_the_uncaptured_user_agent() {
    for os in [ClientOs::Macos, ClientOs::Ios] {
        for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
            assert_eq!(
                SafariRules::identity(&profile(), os, kind),
                Err(IdentityError::NotCaptured {
                    os,
                    field: "user_agent"
                }),
                "{os:?} {kind:?}"
            );
        }
    }
}

/// Every header of a measured shape is either the UA/Accept*, a request
/// header of the identity, or a body header the carrier writes.
#[test]
fn request_headers_cover_the_measured_header_order() {
    let p = profile();
    for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
        let extra = request_headers(kind);
        let plan = SafariRules::h2_plan(&p, kind);
        for name in &plan.header_order {
            let covered = matches!(
                name.as_str(),
                "user-agent"
                    | "accept"
                    | "accept-encoding"
                    | "accept-language"
                    | "content-type"
                    | "content-length"
            ) || extra.iter().any(|(n, _)| n == name);
            assert!(covered, "{kind:?} {name}");
        }
        assert!(extra.iter().all(|(n, _)| plan.header_order.contains(n)));
    }
    assert!(request_headers(RequestKind::FetchPost)
        .iter()
        .any(|(n, v)| n == "origin" && *v == IdentityValue::FromRequest));
}

#[test]
fn a_headless_agent_is_not_used_for_a_headed_request() {
    let mut p = profile();
    p.identity.user_agents.push(UserAgent {
        os: ClientOs::Macos,
        form: UaForm::Headless,
        value: "test Version/26.3.1 Safari/test".to_owned(),
    });
    SafariRules::validate(&p).unwrap();
    assert!(matches!(
        SafariRules::identity(&p, ClientOs::Macos, RequestKind::Navigation),
        Err(IdentityError::NotCaptured {
            field: "user_agent",
            ..
        })
    ));
    p.identity.user_agents[0].form = UaForm::Headed;
    assert!(matches!(
        SafariRules::identity(&p, ClientOs::Macos, RequestKind::Image),
        Err(IdentityError::NotCaptured {
            field: "image_request_shape",
            ..
        })
    ));
}
