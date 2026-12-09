use super::*;
use aegis_core::carrier_program::{CarrierRoute, WebResponseDeclaration};
use aegis_core::fetch_post::{FetchPostContract, FETCH_HEADER_NAMES};
use aegis_core::web_response_profile::WebResponseSettings;
use std::sync::Arc;

fn relay() -> RelaySettings {
    let p = aegis_chrome_profile::chrome_stable();
    let (platform, ua) = if cfg!(target_os = "macos") {
        ("\"macOS\"", p.user_agent.macos.as_str())
    } else if cfg!(target_os = "windows") {
        ("\"Windows\"", p.user_agent.windows.as_str())
    } else {
        ("\"Linux\"", p.user_agent.linux.as_str())
    };
    let values = [
        platform,
        ua,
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
    let contract = FetchPostContract {
        version: 1,
        browser_profile_id: aegis_chrome_profile::active_browser_profile_id().into(),
        measurement_sha256: "a".repeat(64),
        headers: FETCH_HEADER_NAMES
            .iter()
            .zip(values)
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    let mut r = RelaySettings {
        server: "192.0.2.10:443".into(),
        server_name: "site.test".into(),
        browser_profile_id: Some(contract.browser_profile_id.clone()),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        auth_token: String::new(),
        ca_cert: Some("/fixture/outer-ca".into()),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![]),
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "inner.test".into(),
            server_ca: "/fixture/inner-ca".into(),
            cert: "/fixture/device".into(),
            key: "/fixture/device-key".into(),
        }),
        ..RelaySettings::default()
    };
    r.policy.surface_profile_id = Some(SIGNED_CHROME_SURFACE_ID.into());
    r.endpoints.push(aegis_core::RelayEndpointSettings {
        server: r.server.clone(),
        server_name: r.server_name.clone(),
        masque_server: None,
        masque_server_name: None,
    });
    r.web_response = Some(WebResponseSettings {
        tcp_rotation: Default::default(),
        authority: r.server_name.clone(),
        descriptor_path: "/descriptor".into(),
        allowed_ingress_ips: vec!["192.0.2.10".parse().unwrap()],
        credential_file: "/fixture/private-admission".into(),
    });
    r.carrier_program = Some(CarrierProgramSettings {
        routes: vec![CarrierRoute {
            channel: CarrierChannel::WebResponse,
            endpoint_index: 0,
        }],
        bridge: None,
        web_response: Some(WebResponseDeclaration {
            authority: r.server_name.clone(),
            descriptor_path: "/descriptor".into(),
            allowed_ingress_ips: vec!["192.0.2.10".parse().unwrap()],
            fetch_post: Some(contract),
        }),
        ech_scope: None,
        fronted_ech_authority: None,
    });
    r
}

#[test]
fn signed_fetch_survives_endpoint_projection_without_mutable_policy_reopen() {
    let mut r = relay();
    let session = BrowserProfileSession::admit_relay(r.browser_profile_id.as_deref(), &r).unwrap();
    r.browser_profile_runtime = Some(Arc::new(session));
    let endpoint = crate::relay_endpoint_policy::effective_relay_endpoints(&r).remove(0);
    let mut selected = crate::relay_endpoint_policy::relay_settings_for_endpoint(&r, &endpoint);
    assert!(selected.carrier_program.is_none());
    let capability = selected.browser_profile_runtime.clone().unwrap();
    assert!(capability.fetch_post_contract(&selected).unwrap().is_some());
    selected.server = "192.0.2.99:443".into();
    assert!(capability.fetch_post_contract(&selected).is_err());
}

#[test]
fn unsigned_or_unknown_fetch_refuses_before_credentials_or_network() {
    let mut r = relay();
    r.browser_profile_id = None;
    assert!(BrowserProfileSession::admit_relay(None, &r).is_err());
    let mut r = relay();
    r.carrier_program
        .as_mut()
        .unwrap()
        .web_response
        .as_mut()
        .unwrap()
        .fetch_post
        .as_mut()
        .unwrap()
        .version = 2;
    assert!(BrowserProfileSession::admit_relay(r.browser_profile_id.as_deref(), &r).is_err());
}

#[test]
fn finite_fetch_route_cannot_fall_through_the_shared_legacy_h2_request_builder() {
    let mut r = relay();
    let session = BrowserProfileSession::admit_relay(r.browser_profile_id.as_deref(), &r).unwrap();
    r.browser_profile_runtime = Some(Arc::new(session));
    let endpoint = crate::relay_endpoint_policy::effective_relay_endpoints(&r).remove(0);
    let selected = crate::relay_endpoint_policy::relay_settings_for_endpoint(&r, &endpoint);
    assert!(crate::prepared_outer_tls::h2_carrier_request_from_held(
        &selected,
        None,
        aegis_core::https_bridge::Purpose::Traffic
    )
    .is_err());
}

#[test]
fn legacy_enrollment_binding_keeps_its_existing_post_admission_overlays() {
    let mut r = relay();
    r.carrier_program = None;
    r.web_response = None;
    r.endpoints.clear();
    let session = BrowserProfileSession::admit_relay(r.browser_profile_id.as_deref(), &r).unwrap();
    // OnlineProfile binds the browser before reading its protected bridge/ECH
    // overlays. No fetch route exists here; that established legacy sequence
    // must not acquire the new fetch-only whole-config hash restriction.
    r.https_bridge = Some(aegis_core::https_bridge::ClientSettings {
        authority: "site.test".into(),
        path: "/stream".into(),
        enrollment_path: "/enroll".into(),
        credential_file: "/fixture/bridge-admission".into(),
    });
    assert!(BrowserProfileAttemptAdmission::check_attempt(
        &session,
        &r,
        TunnelTransportFamily::GrpcStream
    )
    .is_ok());
}
