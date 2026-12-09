use aegis_browser_profile::{parse_profile, FamilyRules, TlsPlan, Transport};

use super::policy::{
    admit_interface, admit_os, alpn_allowed, on_required_interface, preflight, refused_name,
    EchRequirement, OsVersionGate, PathInterface, Refusal,
};
use crate::{SafariRules, SAFARI_26_3_1_TOML};

fn plan(transport: Transport) -> TlsPlan {
    let profile = parse_profile(SAFARI_26_3_1_TOML).expect("profile parses");
    SafariRules::tls_plan(&profile, transport)
}

fn path() -> Vec<PathInterface> {
    vec![
        PathInterface {
            name: "en0".into(),
            index: 12,
            point_to_point: false,
        },
        PathInterface {
            name: "utun4".into(),
            index: 30,
            point_to_point: true,
        },
    ]
}

#[test]
fn tunnel_and_peer_to_peer_names_are_refused() {
    for name in [
        "", "utun0", "ipsec1", "lo0", "ppp0", "awdl0", "llw0", "feth3",
    ] {
        assert!(refused_name(name), "{name}");
    }
    for name in ["en0", "en7", "pdp_ip0", "bridge100"] {
        assert!(!refused_name(name), "{name}");
    }
}

#[test]
fn interface_must_match_name_and_index_on_the_path() {
    let path = path();
    assert_eq!(admit_interface(Some(("en0", 12)), &path).unwrap().index, 12);
    for relay in [
        None,
        Some(("en0", 13)),
        Some(("en1", 12)),
        Some(("utun4", 30)),
    ] {
        assert_eq!(
            admit_interface(relay, &path),
            Err(Refusal::InterfaceUnresolved)
        );
    }
    let p2p = vec![PathInterface {
        name: "en5".into(),
        index: 5,
        point_to_point: true,
    }];
    assert_eq!(
        admit_interface(Some(("en5", 5)), &p2p),
        Err(Refusal::InterfaceUnresolved)
    );
}

#[test]
fn preflight_takes_alpn_from_the_safari_tcp_plan_only() {
    let ok = preflight(
        &plan(Transport::Tcp),
        Some(("en0", 12)),
        &path(),
        EchRequirement::NotRequired,
        &OsVersionGate::AnyVersion,
        "26.3.1",
    )
    .unwrap();
    assert_eq!(ok.alpn, ["h2", "http/1.1"]);
    let quic = preflight(
        &plan(Transport::Quic),
        Some(("en0", 12)),
        &path(),
        EchRequirement::NotRequired,
        &OsVersionGate::AnyVersion,
        "26.3.1",
    );
    assert!(matches!(quic, Err(Refusal::PlanUnsupported(_))));
}

/// Owner question 1: with ECH required the native stack refuses before I/O.
#[test]
fn ech_required_is_refused_before_anything_else() {
    let refused = preflight(
        &plan(Transport::Tcp),
        None,
        &[],
        EchRequirement::Required,
        &OsVersionGate::AnyVersion,
        "26.3.1",
    );
    assert_eq!(refused, Err(Refusal::EchUnavailable));
    assert_eq!(
        Refusal::EchUnavailable.code(),
        "apple_native_ech_unavailable"
    );
}

/// Owner question 2: both gates work; only the catalog data picks one.
#[test]
fn os_version_gate_supports_both_answers() {
    assert_eq!(admit_os(&OsVersionGate::AnyVersion, "27.2.1"), Ok(()));
    let measured = OsVersionGate::OnlyMeasured(vec!["26.3.1".into()]);
    assert_eq!(admit_os(&measured, "26.3.1"), Ok(()));
    assert_eq!(admit_os(&measured, "27.2.1"), Err(Refusal::OsUnmeasured));
}

#[test]
fn ready_checks_need_an_offered_alpn_and_only_the_required_interface() {
    let offered = vec!["h2".to_owned(), "http/1.1".to_owned()];
    assert!(alpn_allowed(&offered, Some("h2")));
    assert!(!alpn_allowed(&offered, Some("h3")));
    assert!(!alpn_allowed(&offered, None));
    let en0 = path()[0].clone();
    assert!(on_required_interface(&en0, &[12]));
    assert!(!on_required_interface(&en0, &[]));
    assert!(!on_required_interface(&en0, &[12, 30]));
}
