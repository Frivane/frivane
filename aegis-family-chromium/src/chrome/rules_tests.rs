//! E1: the checked-in Chrome 157 profile converts to the family-neutral
//! profile without loss, and the Chrome plans carry the values the M0
//! reference tests pin (H2 preface fixture, cipher/group/sigalg lists, QUIC
//! transport recipe, POST identity).

use aegis_browser_profile::decode_hex;
use aegis_browser_profile::schema::{
    EchGreasePlan, ExtSlot, ExtensionOrder, Param, PseudoHeader, TpOrder, VersionSlot,
};
use aegis_browser_profile::{
    ClientOs, FamilyRules, IdentityError, IdentityValue, OsAdmission, RequestKind, Transport,
};

use super::*;

fn chrome_157() -> ChromeProfile {
    ChromeProfile::parse_with_fixture(PROFILE_TEXT, PREFACE_HEX).expect("checked-in Chrome profile")
}

#[test]
fn chrome_157_round_trips_without_loss() {
    let original = chrome_157();
    let neutral = to_browser_profile(&original).unwrap();
    assert_eq!(to_chrome_profile(&neutral).unwrap(), original);
    assert_eq!(neutral.version, "157.0.8103.38");
    assert_eq!(neutral.not_captured, ["h3"]);
    Chrome::validate(&neutral).unwrap();
}

#[test]
fn h2_plan_preface_is_the_m0_fixture() {
    let neutral = to_browser_profile(&chrome_157()).unwrap();
    let plan = Chrome::h2_plan(&neutral, RequestKind::FetchPost);
    assert_eq!(
        plan.connection_preface(),
        decode_hex(PREFACE_HEX.trim()).unwrap()
    );
    assert_eq!(plan.connection_preface(), chrome_157().http2_preface());
    assert_eq!(
        plan.pseudo_header_order,
        [
            PseudoHeader::Method,
            PseudoHeader::Authority,
            PseudoHeader::Scheme,
            PseudoHeader::Path
        ]
    );
    assert_eq!(plan.first_stream_id, 1);
    assert_eq!(plan.header_order, chrome_157().http2.header_order);
    let priority = plan.priority.expect("fetch POST priority");
    let measured = chrome_157()
        .http2
        .headers_priority
        .expect("measured priority");
    assert_eq!(
        (priority.exclusive, priority.dependency, priority.weight),
        (measured.exclusive, measured.dependency, measured.weight)
    );
    let navigation = Chrome::h2_plan(&neutral, RequestKind::Navigation);
    assert!(navigation.header_order.is_empty() && navigation.priority.is_none());
}

#[test]
fn tls_plans_give_the_same_aws_lc_inputs() {
    let chrome = chrome_157();
    let neutral = to_browser_profile(&chrome).unwrap();
    let tcp = Chrome::tls_plan(&neutral, Transport::Tcp);
    let names = |entries: &[aegis_browser_profile::schema::CipherEntry]| {
        entries
            .iter()
            .map(|e| e.name.clone())
            .collect::<Vec<_>>()
            .join(":")
    };
    assert_eq!(
        tcp.hello.tls13_ciphers.join(":"),
        chrome.tls.tls13_cipher_string()
    );
    assert_eq!(
        names(&tcp.hello.tls12_ciphers),
        chrome.tls.tls12_cipher_string()
    );
    assert_eq!(tcp.hello.groups.join(":"), chrome.tls.groups_string());
    assert_eq!(
        tcp.hello.signature_algorithms,
        chrome.tls.signature_algorithms
    );
    assert_eq!(tcp.hello.alpn, chrome.tls.alpn_h2_http11);
    assert_eq!(tcp.carrier_alpn_http11, chrome.tls.alpn_http11);
    assert_eq!(tcp.carrier_alpn_h2, chrome.tls.alpn_h2);
    assert_eq!(tcp.hello.extension_order, ExtensionOrder::Permute);
    assert_eq!(tcp.hello.ech_grease, EchGreasePlan::StackDefault);
    assert!(tcp.hello.grease.signature_algorithm && tcp.hello.grease.cipher);
    let opaque = tcp
        .hello
        .opaque_extensions
        .iter()
        .map(|e| (e.id, e.body.clone()))
        .collect::<Vec<_>>();
    let measured = chrome
        .tls
        .opaque_extensions
        .iter()
        .map(|e| (e.id, e.body.clone()))
        .collect::<Vec<_>>();
    assert_eq!(opaque, measured);
    assert_eq!(tcp.required_stack_patches, [PATCH_AWS_LC_CHROME]);

    let quic = Chrome::tls_plan(&neutral, Transport::Quic);
    assert_eq!(
        quic.hello.tls13_ciphers.join(":"),
        chrome.quic.tls13_cipher_string()
    );
    assert_eq!(quic.hello.groups.join(":"), chrome.quic.groups_string());
    assert_eq!(
        quic.hello.signature_algorithms,
        chrome.quic.signature_algorithms
    );
    assert_eq!(quic.hello.alpn, chrome.quic.alpn);
    assert!(quic.hello.grease.is_none());
    assert!(quic.hello.tls12_ciphers.is_empty());
}

#[test]
fn quic_plan_is_the_measured_chrome_157_recipe() {
    let neutral = to_browser_profile(&chrome_157()).unwrap();
    let plan = Chrome::quic_plan(&neutral);
    let tp = &plan.transport;
    assert!(tp.apply);
    assert_eq!(tp.initial_max_data, 15_728_640);
    assert_eq!(
        (
            tp.initial_max_stream_data_bidi_local,
            tp.initial_max_stream_data_bidi_remote,
            tp.initial_max_stream_data_uni
        ),
        (6_291_456, 6_291_456, 6_291_456)
    );
    assert_eq!(tp.initial_max_streams_bidi, Param::Value(100));
    assert_eq!(tp.initial_max_streams_uni, Param::Value(103));
    assert_eq!(tp.max_idle_timeout_ms, Param::Value(30_000));
    assert_eq!(tp.max_ack_delay_ms, Param::Absent);
    assert_eq!(tp.active_connection_id_limit, Param::Absent);
    assert_eq!(tp.google_initial_rtt, Param::Stack);
    assert!(!tp.grease_quic_bit);
    assert_eq!(tp.max_datagram_frame_size, Some(65_536));
    let version = tp
        .version_information
        .as_ref()
        .expect("version_information");
    assert_eq!(version.available, [VersionSlot::V1, VersionSlot::Grease]);
    assert!(version.shuffle_available);
    assert_eq!(tp.google_connection_options.as_deref(), Some("ORIGNOIP"));
    assert_eq!(tp.order, TpOrder::Shuffle);
    assert_eq!(plan.initial.scid_len, 0);
    assert_eq!(plan.initial.datagram_size, 1250);
}

#[test]
fn post_identity_is_the_client_constant() {
    let neutral = to_browser_profile(&chrome_157()).unwrap();
    let identity = Chrome::identity(&neutral, ClientOs::Macos, RequestKind::FetchPost).unwrap();
    assert_eq!(identity.user_agent, chrome_157().user_agent.macos);
    let header = |name: &str| {
        identity
            .extra_headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(
        header("sec-ch-ua"),
        Some(IdentityValue::Fixed(
            "\"Chromium\";v=\"157\", \"Not-A.Brand\";v=\"99\"".to_owned()
        ))
    );
    assert_eq!(
        header("sec-ch-ua-platform"),
        Some(IdentityValue::Fixed("\"macOS\"".to_owned()))
    );
    assert_eq!(header("origin"), Some(IdentityValue::FromRequest));
    assert_eq!(
        Chrome::identity(&neutral, ClientOs::Linux, RequestKind::Connect),
        Err(IdentityError::NotCaptured {
            os: ClientOs::Linux,
            field: "request_kind"
        })
    );
    assert_eq!(Chrome::allowed_on(ClientOs::Android), OsAdmission::Pending);
    assert_eq!(Chrome::allowed_on(ClientOs::Ios), OsAdmission::Refused);
}

#[test]
fn stock_limits_refuse_capabilities_chrome_has_no_patch_for() {
    let base = to_browser_profile(&chrome_157()).unwrap();
    let mut fixed = base.clone();
    fixed.tls.hello.extension_order = ExtensionOrder::Fixed(vec![ExtSlot::Grease, ExtSlot::Id(0)]);
    assert!(Chrome::validate(&fixed).is_err());
    let mut first_stream = base.clone();
    first_stream.http2.first_stream_id = 3;
    assert!(Chrome::validate(&first_stream).is_err());
    let mut unknown_share = base;
    unknown_share.tls.hello.x25519_shared_with_hybrid = None;
    assert!(Chrome::validate(&unknown_share).is_err());
}
