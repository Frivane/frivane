use super::*;

const DIGEST: &str = "500f39ead5bec5ff4587a98ef9e307b7698cd789885e79ada3b16aa39bee0d98";

fn request() -> HeartbeatRequest {
    HeartbeatRequest {
        mode: HeartbeatMode::Admit,
        seq: 42,
        scope_sha256: DIGEST.into(),
        lan: "bridge100:23:192.168.64.1/24".into(),
    }
}

#[test]
fn gateway_heartbeat_request_is_canonical_and_bounded() {
    let bytes = request().encode();
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        format!("{{\"lan\":\"bridge100:23:192.168.64.1/24\",\"mode\":\"admit\",\"scope_sha256\":\"{DIGEST}\",\"seq\":42}}")
    );
    assert_eq!(HeartbeatRequest::decode(&bytes), Ok(request()));
    let mut close = request();
    close.mode = HeartbeatMode::Close;
    assert_eq!(HeartbeatRequest::decode(&close.encode()), Ok(close));
    let text = String::from_utf8(bytes).unwrap();
    let cases = [
        (text.replace("admit", "open"), "heartbeat_malformed"),
        (text.replace(DIGEST, &DIGEST[1..]), "heartbeat_malformed"),
        (
            text.replace("bridge100:23", "bridge0:23"),
            "lan_key_malformed",
        ),
        (
            text.replace("bridge100:23", "bridge100:0"),
            "lan_key_malformed",
        ),
        (
            text.replace("192.168.64.1/24", "192.168.64.1/33"),
            "lan_key_malformed",
        ),
        (
            text.replace("192.168.64.1/24", "192.168.064.1/24"),
            "lan_key_malformed",
        ),
        (text.replace(",\"seq\":42", ""), "heartbeat_malformed"),
        (text.replace(":42", ":-1"), "heartbeat_malformed"),
        (
            text.replace("{\"lan\"", "{ \"lan\""),
            "heartbeat_noncanonical",
        ),
        (
            text.replace("\"seq\":42}", "\"seq\":42,\"x\":1}"),
            "heartbeat_malformed",
        ),
    ];
    for (text, code) in cases {
        assert_eq!(
            HeartbeatRequest::decode(text.as_bytes()),
            Err(code),
            "{text}"
        );
    }
    assert_eq!(
        HeartbeatRequest::decode(&vec![b' '; MAX_HEARTBEAT_BYTES + 1]),
        Err("heartbeat_oversized")
    );
}

#[test]
fn gateway_lan_and_tunnel_keys_round_trip() {
    let lan = LanGeneration::parse_key("bridge100:23:192.168.64.1/24").unwrap();
    assert_eq!(lan.address, "192.168.64.1".parse::<Ipv4Addr>().unwrap());
    assert_eq!(lan.subnet, Ipv4Net::parse("192.168.64.0/24").unwrap());
    assert_eq!(lan.key(), "bridge100:23:192.168.64.1/24");
    for bad in [
        "bridge100:23",
        "en0:23:192.168.64.1/24",
        "bridge100:x:192.168.64.1/24",
        "bridge100:23:192.168.64.1",
    ] {
        assert!(LanGeneration::parse_key(bad).is_err(), "{bad}");
    }
    let tunnel = TunnelIdentity::parse_key("utun6:31:1280").unwrap();
    assert_eq!(
        tunnel,
        TunnelIdentity {
            name: "utun6".into(),
            index: 31,
            mtu: 1280
        }
    );
    for bad in [
        "utun6:31",
        "utun6:31:1280:1",
        "ipsec0:31:1280",
        "utun6:0:1280",
        "utun6:31:576",
        "utun6:31:70000",
    ] {
        assert!(TunnelIdentity::parse_key(bad).is_err(), "{bad}");
    }
}

#[test]
fn gateway_heartbeat_report_round_trips_and_open_needs_a_tunnel() {
    let open = HeartbeatReport {
        gate_open: true,
        reason: "gate_open".into(),
        seq: 42,
        tunnel: Some(TunnelIdentity {
            name: "utun6".into(),
            index: 31,
            mtu: 1280,
        }),
        authority: Some(Authority::LocalAdministrator),
    };
    assert_eq!(
        HeartbeatReport::from_value(&open.to_value()),
        Some(open.clone())
    );
    let closed = HeartbeatReport {
        gate_open: false,
        reason: "session_not_ready".into(),
        seq: 43,
        tunnel: None,
        authority: None,
    };
    assert_eq!(
        HeartbeatReport::from_value(&closed.to_value()),
        Some(closed)
    );
    let mut value = open.to_value();
    value["tunnel"] = serde_json::Value::Null;
    assert_eq!(HeartbeatReport::from_value(&value), None);
    let mut value = open.to_value();
    value["authority"] = serde_json::Value::Null;
    assert_eq!(HeartbeatReport::from_value(&value), None);
    let mut value = open.to_value();
    value["tunnel"]["name"] = "en0".into();
    assert_eq!(HeartbeatReport::from_value(&value), None);
    let mut value = open.to_value();
    value["reason"] = "Not A Code".into();
    assert_eq!(HeartbeatReport::from_value(&value), None);
    let mut value = open.to_value();
    value["extra"] = 1.into();
    assert_eq!(HeartbeatReport::from_value(&value), None);
}

pub(crate) fn status() -> HelperStatus {
    HelperStatus {
        state: "admitted".into(),
        reason: "provider_gate_open".into(),
        scope_sha256: Some(DIGEST.into()),
        authority: Some(Authority::LocalAdministrator),
        lan: Some("bridge100:23:192.168.64.1/24".into()),
        clients: vec!["192.168.64.0/24".into()],
        tunnel: Some("utun6:31:1280".into()),
        kernel_build: "25D2128".into(),
        build_status: "candidate".into(),
        forwarding_v4: 0,
        forwarding_v6: 0,
        pf_enabled: true,
        tamper: 0,
        mac_scope_enforceable: false,
    }
}

#[test]
fn gateway_helper_wire_round_trips() {
    for verb in [HelperVerb::Status, HelperVerb::Enable, HelperVerb::Disable] {
        assert_eq!(
            decode_helper_request(&encode_helper_request(verb)),
            Ok(verb)
        );
    }
    assert!(!HelperVerb::Status.requires_approval());
    assert!(HelperVerb::Enable.requires_approval() && HelperVerb::Disable.requires_approval());
    assert_eq!(
        decode_helper_request(b"{\"schema\":\"aegis-gateway-helper-v1\",\"verb\":\"flush\"}"),
        Err("request_malformed")
    );
    assert_eq!(
        decode_helper_request(b"{\"verb\":\"status\",\"schema\":\"aegis-gateway-helper-v1\"}"),
        Err("request_malformed")
    );
    let report = status();
    let bytes = report.encode().unwrap();
    assert_eq!(
        decode_helper_reply(&bytes),
        Ok(HelperReply::Status(report.clone()))
    );
    let off = HelperStatus {
        state: "off".into(),
        reason: "not_enabled".into(),
        scope_sha256: None,
        authority: None,
        lan: None,
        clients: vec![],
        tunnel: None,
        pf_enabled: false,
        forwarding_v4: 1,
        forwarding_v6: 1,
        ..report.clone()
    };
    assert_eq!(
        decode_helper_reply(&off.encode().unwrap()),
        Ok(HelperReply::Status(off))
    );
    assert_eq!(
        decode_helper_reply(&encode_helper_refusal("authorization_denied")),
        Ok(HelperReply::Refused("authorization_denied".into()))
    );
    // A refusal that is not a code becomes the generic one.
    assert_eq!(
        decode_helper_reply(&encode_helper_refusal("Bad Code")),
        Ok(HelperReply::Refused("refused".into()))
    );
    let mut bad = report.clone();
    bad.state = "open".into();
    assert_eq!(bad.encode(), Err("status_unencodable"));
    let mut bad = report;
    bad.clients = vec!["192.168.64.1/24".into()];
    assert_eq!(bad.encode(), Err("status_unencodable"));
}
