use super::*;
use aegis_core::RelayTlsBackend;

fn settings() -> RelaySettings {
    RelaySettings {
        server: "127.0.0.1:8443".into(),
        server_name: "relay.example.invalid".into(),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        browser_profile_id: Some(aegis_chrome_profile::active_browser_profile_id().into()),
        ..RelaySettings::default()
    }
}

#[test]
fn desktop_user_agents_come_from_the_selected_catalog() {
    let profile = aegis_chrome_profile::chrome_stable();
    let id = Some(aegis_chrome_profile::active_browser_profile_id());
    for (os, expected) in [
        (ClientOs::Windows, profile.user_agent.windows.as_str()),
        (ClientOs::Macos, profile.user_agent.macos.as_str()),
        (ClientOs::Linux, profile.user_agent.linux.as_str()),
    ] {
        assert_eq!(user_agent_for_os(id, os).unwrap(), expected);
        assert!(expected.contains("Chrome/157.0.0.0"));
    }
}

#[test]
fn ios_chrome_is_refused_instead_of_impersonating_linux_or_safari() {
    assert!(user_agent_for_os(None, ClientOs::Ios)
        .unwrap_err()
        .to_string()
        .contains("not admitted on iOS"));
    assert!(post_headers_for_os(&settings(), ClientOs::Ios).is_err());
}

#[test]
fn android_uses_source_derived_mobile_identity_without_a_runtime_capture_block() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("chrome157-android-source.json")).unwrap();
    assert_eq!(
        user_agent_for_os(None, ClientOs::Android).unwrap(),
        fixture["user_agent"].as_str().unwrap()
    );
    let headers = post_headers_for_os(&settings(), ClientOs::Android).unwrap();
    for (name, value) in fixture["headers"].as_object().unwrap() {
        assert_eq!(
            headers.get(name.as_str()).unwrap().to_str().unwrap(),
            value.as_str().unwrap()
        );
    }
    let desktop = post_headers_for_os(&settings(), ClientOs::Macos).unwrap();
    assert_eq!(headers["sec-ch-ua"], desktop["sec-ch-ua"]);
    let identity = android::identity_for_profile(aegis_chrome_profile::chrome_stable()).unwrap();
    assert!(identity.capture_pending);
    assert_eq!(identity.provenance, fixture["provenance"].as_str().unwrap());
    assert!(user_agent_for_os(None, ClientOs::Unsupported).is_err());
}

#[test]
fn android_source_identity_cannot_be_borrowed_by_another_profile_version() {
    let mut profile = aegis_chrome_profile::chrome_stable().clone();
    profile.user_agent.major += 1;
    assert!(android::identity_for_profile(&profile).is_err());
    assert!(user_agent_for_os(Some("chrome-158-unqualified"), ClientOs::Android).is_err());
}

#[test]
fn chrome_post_hints_equal_the_authenticated_survey_subset() {
    let captured: serde_json::Value =
        serde_json::from_str(include_str!("chrome157-fetch.json")).unwrap();
    let headers = post_headers_for_os(&settings(), ClientOs::Macos).unwrap();
    for (name, value) in captured["headers"].as_object().unwrap() {
        assert_eq!(
            headers.get(name.as_str()).unwrap().to_str().unwrap(),
            value.as_str().unwrap()
        );
    }
    assert_eq!(headers["origin"], "https://relay.example.invalid");
    assert_eq!(headers.len(), 7);
    assert!(!headers.contains_key("sec-fetch-user"));
    assert!(!headers.contains_key("sec-ch-ua-full-version"));
    assert!(!headers.contains_key("sec-ch-ua-model"));
}

#[test]
fn projected_desktop_platform_matches_its_existing_catalog_ua() {
    for (os, platform) in [
        (ClientOs::Windows, "\"Windows\""),
        (ClientOs::Linux, "\"Linux\""),
    ] {
        let headers = post_headers_for_os(&settings(), os).unwrap();
        assert_eq!(headers["sec-ch-ua-platform"], platform);
        assert_eq!(headers["sec-ch-ua-mobile"], "?0");
    }
}

#[test]
fn rustls_catalog_and_headers_are_not_reimplemented_here() {
    let mut settings = settings();
    settings.tls_backend = RelayTlsBackend::Rustls;
    settings.browser_profile_id = None;
    settings.policy.surface_profile_id = Some("cli_https_compact".into());
    assert!(browser_coherent_identity(&settings).unwrap().is_none());
    for os in [
        ClientOs::Macos,
        ClientOs::Linux,
        ClientOs::Ios,
        ClientOs::Android,
    ] {
        assert!(post_headers_for_os(&settings, os).unwrap().is_empty());
    }
    let profile = super::super::policy::build_session_profile(&settings, None).unwrap();
    assert_eq!(profile.user_agent, "curl/8.7.1");
    settings.browser_profile_id = Some(aegis_chrome_profile::active_browser_profile_id().into());
    assert!(browser_coherent_identity(&settings).is_err());
    assert!(post_headers_for_os(&settings, ClientOs::Macos).is_err());
}

#[test]
fn unsupported_signed_id_refuses_before_request_mutation() {
    let mut settings = settings();
    settings.browser_profile_id = Some("chrome-158-unqualified".into());
    let mut headers = HeaderMap::new();
    headers.insert("x-test-sentinel", HeaderValue::from_static("unchanged"));
    let before = headers.clone();
    assert!(super::super::apply_grpc_request_shape_headers(
        &mut headers,
        &super::super::policy::RelaySessionProfile::default(),
        &settings
    )
    .is_err());
    assert_eq!(headers, before);
}

#[test]
fn invalid_cover_authority_cannot_partially_rewrite_a_request() {
    let mut settings = settings();
    settings.server_name = "invalid authority/".into();
    let mut headers = HeaderMap::new();
    headers.insert("x-test-sentinel", HeaderValue::from_static("unchanged"));
    let before = headers.clone();
    assert!(super::super::apply_grpc_request_shape_headers(
        &mut headers,
        &super::super::policy::RelaySessionProfile::default(),
        &settings
    )
    .is_err());
    assert_eq!(headers, before);
}

#[test]
fn unmeasured_connect_shapes_do_not_borrow_fetch_metadata() {
    let profile = super::super::policy::RelaySessionProfile {
        user_agent: "fixture-only",
        accept_header: "*/*",
        ..Default::default()
    };
    let mut websocket = HeaderMap::new();
    super::super::apply_websocket_request_shape_headers(&mut websocket, &profile).unwrap();
    let mut masque = HeaderMap::new();
    super::super::apply_masque_request_shape_headers(&mut masque, &profile).unwrap();
    for headers in [websocket, masque] {
        assert!(!headers
            .keys()
            .any(|name| name.as_str().starts_with("sec-ch-")
                || name.as_str().starts_with("sec-fetch-")));
    }
}

#[test]
fn production_policy_and_grpc_builder_carry_the_same_chrome_identity() {
    let settings = settings();
    let selected = super::super::policy::build_session_profile(&settings, None);
    if user_agent_for_os(settings.browser_profile_id.as_deref(), host_os()).is_err() {
        assert!(selected.is_err()); // Exercise the real mobile/unsupported gate too.
        return;
    }
    let profile = selected.unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/grpc"));
    headers.insert("te", HeaderValue::from_static("trailers"));
    super::super::apply_grpc_request_shape_headers(&mut headers, &profile, &settings).unwrap();
    assert_eq!(headers["user-agent"], profile.user_agent);
    for (name, value) in post_headers_for_os(&settings, host_os()).unwrap().iter() {
        assert_eq!(headers.get(name), Some(value));
    }
    let order = &aegis_chrome_profile::chrome_stable().http2.header_order;
    let ranks: Vec<_> = headers
        .keys()
        .filter_map(|name| order.iter().position(|expected| expected == name.as_str()))
        .collect();
    assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]));
    // Still native gRPC. Adding hints must not disguise its framing as fetch v1.
    assert_eq!(headers["content-type"], "application/grpc");
    assert_eq!(headers["te"], "trailers");
}
