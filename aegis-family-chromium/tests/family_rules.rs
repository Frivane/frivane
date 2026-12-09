use aegis_browser_profile::{
    parse_profile, stack_patches_satisfied, ClientOs, FamilyRules, IdentityError, OsAdmission,
    RequestKind, Transport,
};
use aegis_family_chromium::{base::plans::*, edge, opera};

fn plans<R: FamilyRules>(text: &str) {
    let p = parse_profile(text).expect("shared schema 2");
    R::validate(&p).expect("captured family");
    assert!(!p.qualified);
    let declared = [
        PATCH_AWS_LC_CHROME,
        PATCH_QUINN_CHROME_INITIAL,
        PATCH_H2_CHROME_HEADERS,
    ];
    for t in [Transport::Tcp, Transport::Quic] {
        let plan = R::tls_plan(&p, t);
        assert_eq!(plan.transport, t);
        assert_eq!(
            plan.hello,
            if t == Transport::Tcp {
                p.tls.hello.clone()
            } else {
                p.quic.hello.clone()
            }
        );
        assert_eq!(plan.carrier_alpn_http11, p.tls.carrier_alpn_http11);
        assert_eq!(plan.carrier_alpn_h2, p.tls.carrier_alpn_h2);
        assert_eq!(plan.required_stack_patches, [PATCH_AWS_LC_CHROME]);
        assert!(!stack_patches_satisfied(&plan.required_stack_patches, &[]));
        assert!(stack_patches_satisfied(
            &plan.required_stack_patches,
            &declared
        ));
    }
    let q = R::quic_plan(&p);
    assert_eq!(q.hello, p.quic.hello);
    assert_eq!(q.transport, p.quic.transport);
    assert_eq!(q.initial, p.quic.initial);
    assert_eq!(
        q.transport.google_connection_options.as_deref(),
        Some("ORIG")
    );
    assert_eq!(
        q.required_stack_patches,
        [PATCH_AWS_LC_CHROME, PATCH_QUINN_CHROME_INITIAL]
    );
    assert!(!stack_patches_satisfied(&q.required_stack_patches, &[]));
    assert!(stack_patches_satisfied(
        &q.required_stack_patches,
        &declared
    ));
    for kind in [
        RequestKind::Navigation,
        RequestKind::FetchPost,
        RequestKind::Image,
    ] {
        let h = R::h2_plan(&p, kind);
        let shape = p.http2.request(kind).expect("captured request");
        assert_eq!(h.settings, p.http2.settings);
        assert_eq!(
            h.connection_window_increment,
            p.http2.connection_window_increment
        );
        assert_eq!(h.stream_window_increment, None);
        assert_eq!(h.first_stream_id, 1);
        assert_eq!(h.pseudo_header_order, p.http2.pseudo_header_order);
        assert_eq!(h.header_order, shape.header_order);
        assert_eq!(h.priority, shape.priority);
        assert_eq!(h.required_stack_patches, [PATCH_H2_CHROME_HEADERS]);
        assert!(!stack_patches_satisfied(&h.required_stack_patches, &[]));
        assert!(stack_patches_satisfied(
            &h.required_stack_patches,
            &declared
        ));
    }
    let connect = R::h2_plan(&p, RequestKind::Connect);
    assert!(connect.header_order.is_empty());
    assert!(connect.priority.is_none());
}

fn identities<R: FamilyRules>(text: &str) {
    let p = parse_profile(text).unwrap();
    for os in [
        ClientOs::Macos,
        ClientOs::Windows,
        ClientOs::Linux,
        ClientOs::Android,
        ClientOs::Ios,
    ] {
        assert_eq!(
            R::allowed_on(os),
            if os == ClientOs::Macos {
                OsAdmission::Pending
            } else {
                OsAdmission::Refused
            }
        );
        for kind in [
            RequestKind::Navigation,
            RequestKind::FetchPost,
            RequestKind::Image,
            RequestKind::Connect,
        ] {
            assert!(matches!(
                R::identity(&p, os, kind),
                Err(IdentityError::NotCaptured { .. })
            ));
        }
    }
}

#[test]
fn edge_plans_use_the_shared_profile() {
    plans::<edge::EdgeRules>(edge::PROFILE_TOML);
}
#[test]
fn opera_plans_use_the_shared_profile() {
    plans::<opera::OperaRules>(opera::PROFILE_TOML);
}
#[test]
fn edge_does_not_present_headless_identity_as_headed() {
    identities::<edge::EdgeRules>(edge::PROFILE_TOML);
}
#[test]
fn opera_does_not_present_headless_identity_as_headed() {
    identities::<opera::OperaRules>(opera::PROFILE_TOML);
}

#[test]
fn family_rules_refuse_cross_family_and_changed_capture() {
    let edge = parse_profile(edge::PROFILE_TOML).unwrap();
    let opera = parse_profile(opera::PROFILE_TOML).unwrap();
    assert!(edge::EdgeRules::validate(&opera).is_err());
    assert!(opera::OperaRules::validate(&edge).is_err());
    for mut p in [edge, opera] {
        p.qualified = true;
        assert!(edge::EdgeRules::validate(&p).is_err());
        assert!(opera::OperaRules::validate(&p).is_err());
    }
}

#[test]
fn shared_rules_refuse_changes_to_every_capture_section() {
    for text in [edge::PROFILE_TOML, opera::PROFILE_TOML] {
        let original = parse_profile(text).unwrap();
        let mut variants = Vec::new();
        let mut p = original.clone();
        p.measured_on = "2026-11-17".to_owned();
        variants.push(p);
        let mut p = original.clone();
        p.identity.user_agents[0].form = aegis_browser_profile::UaForm::Headed;
        variants.push(p);
        let mut p = original.clone();
        p.identity.brands.swap(0, 1);
        variants.push(p);
        let mut p = original.clone();
        p.tls.hello.signature_algorithms.swap(0, 1);
        variants.push(p);
        let mut p = original.clone();
        p.quic.transport.google_connection_options = Some("ORIGNOIP".to_owned());
        variants.push(p);
        let mut p = original.clone();
        p.quic.initial.datagram_size += 1;
        variants.push(p);
        let mut p = original.clone();
        p.http2.requests[0].accept = Some("*/*".to_owned());
        variants.push(p);
        let mut p = original.clone();
        p.http2.settings.swap(0, 1);
        variants.push(p);
        let mut p = original.clone();
        p.not_captured.pop();
        variants.push(p);
        for p in variants {
            assert!(edge::EdgeRules::validate(&p).is_err());
            assert!(opera::OperaRules::validate(&p).is_err());
        }
        if original.family == aegis_browser_profile::Family::Opera {
            let mut p = original;
            p.tls.hello.opaque_extensions[0].body[0] ^= 1;
            assert!(opera::OperaRules::validate(&p).is_err());
        }
    }
}
