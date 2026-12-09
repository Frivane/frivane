//! Разбор снимков iproute2 без команд, root и изменений сети.
use super::{parse_default, parse_pin};
use serde_json::{json, Value};

const CAPTURE: &str = "aegis-tun0";

fn pin(row: Value, default: Option<&[(String, String)]>) -> bool {
    parse_pin(
        &serde_json::to_vec(&json!([row])).unwrap(),
        CAPTURE,
        default,
    )
    .unwrap()
}

#[test]
fn pin_requires_current_gateway_and_device() {
    let default = [("fe80::1".into(), "wan0".into())];
    for (gateway, device, expected) in [
        ("fe80::1", "wan0", true),
        ("fe80::2", "wan0", false),
        ("fe80::1", "wan1", false),
        ("fe80::2", "wan1", false),
    ] {
        assert_eq!(
            pin(
                json!({"gateway": gateway, "dev": device, "flags": []}),
                Some(&default)
            ),
            expected,
            "{gateway}, {device}"
        );
    }
}

#[test]
fn absent_default_keeps_existing_wan_pin() {
    for raw in [
        b"[]".as_slice(),
        br#"[{"gateway":"fe80::1","dev":"aegis-tun0"},
                                    {"gateway":"fe80::1","dev":"lo"}]"#,
    ] {
        assert_eq!(parse_default(raw, CAPTURE).unwrap(), None);
    }
    assert!(pin(json!({"gateway": "fe80::1", "dev": "wan0"}), None));
    assert!(!parse_pin(b"[]", CAPTURE, None).unwrap());
}

#[test]
fn unusable_pins_are_refused_with_and_without_default() {
    let default = [("fe80::1".into(), "wan0".into())];
    for row in [
        json!({"gateway": "fe80::1", "dev": CAPTURE}),
        json!({"gateway": "fe80::1", "dev": "lo"}),
        json!({"gateway": "fe80::1", "dev": ""}),
        json!({"gateway": "fe80::1"}),
        json!({"dev": "wan0"}),
        json!({"gateway": "invalid", "dev": "wan0"}),
        json!({"gateway": "fe80::1", "dev": "wan0", "type": "blackhole"}),
        json!({"gateway": "fe80::1", "dev": "wan0", "flags": ["linkdown"]}),
        json!({"gateway": "fe80::1", "dev": "wan0", "flags": ["dead"]}),
        json!({"gateway": "fe80::1", "dev": "wan0", "flags": ["onlink", "dead"]}),
        json!({"gateway": "fe80::1", "dev": "wan0", "flags": "dead"}),
    ] {
        for wan in [Some(default.as_slice()), None] {
            assert!(!pin(row.clone(), wan), "{row}");
        }
    }
    assert!(pin(
        json!({"gateway": "fe80::1", "dev": "wan0", "type": "unicast",
                       "flags": ["onlink"]}),
        Some(&default)
    ));
}

#[test]
fn default_selects_first_usable_wan_hop() {
    let rows = json!([
        {"dev": CAPTURE, "gateway": "fe80::1"},
        {"dev": "lo", "gateway": "fe80::1"},
        {"dev": "wan0", "gateway": "fe80::1", "flags": ["linkdown"]},
        {"dev": "wan0", "gateway": "fe80::1", "flags": ["dead"]},
        {"dev": "wan0"},
        {"dev": "wan1", "gateway": "fe80::2", "type": "unicast", "flags": []},
        {"dev": "wan2", "gateway": "fe80::3"}
    ]);
    let default = parse_default(&serde_json::to_vec(&rows).unwrap(), CAPTURE).unwrap();
    assert_eq!(default, Some(vec![("fe80::2".into(), "wan1".into())]));
    assert!(pin(
        json!({"gateway": "fe80::2", "dev": "wan1"}),
        default.as_deref()
    ));
    assert!(!pin(
        json!({"gateway": "fe80::1", "dev": "wan0"}),
        default.as_deref()
    ));
}

#[test]
fn unusable_wan_default_is_not_an_absent_default() {
    for row in [
        json!({"dev": "wan0"}),
        json!({"gateway": "invalid", "dev": "wan0"}),
        json!({"gateway": "fe80::1", "dev": "wan0", "flags": ["linkdown"]}),
        json!({"gateway": "fe80::1", "dev": "wan0", "flags": ["dead"]}),
    ] {
        assert!(parse_default(&serde_json::to_vec(&json!([row])).unwrap(), CAPTURE).is_err());
    }
}

#[test]
fn later_matching_pin_is_found() {
    let rows = br#"[{"gateway":"fe80::1","dev":"wan0","flags":["dead"]},
                   {"gateway":"fe80::2","dev":"wan1","flags":[]}]"#;
    let default = [("fe80::2".into(), "wan1".into())];
    assert!(parse_pin(rows, CAPTURE, Some(&default)).unwrap());
}

#[test]
fn malformed_route_json_is_an_error() {
    for raw in [b"invalid".as_slice(), b"{}", b"null"] {
        assert!(parse_default(raw, CAPTURE).is_err());
        assert!(parse_pin(raw, CAPTURE, None).is_err());
    }
}

#[test]
fn multipath_default_selects_first_usable_nexthop() {
    for (flags, gateway, device) in [
        ("[]", "fe80::1", "wan0"),
        (r#"["linkdown"]"#, "fe80::2", "wan1"),
    ] {
        let raw = format!(
            r#"[{{"dst":"default","flags":[],"nexthops":[
                {{"gateway":"fe80::1","dev":"wan0","flags":{flags},"weight":1}},
                {{"gateway":"fe80::2","dev":"wan1","flags":[],"weight":1}}
            ]}}]"#
        );
        let default = parse_default(raw.as_bytes(), CAPTURE).unwrap();
        let hops = default.as_deref().unwrap();
        assert_eq!(hops.first(), Some(&(gateway.into(), device.into())));
        assert_eq!(hops.len(), if flags == "[]" { 2 } else { 1 });
        assert_eq!(
            pin(json!({"gateway": "fe80::1", "dev": "wan0"}), Some(hops)),
            flags == "[]"
        );
        assert!(pin(
            json!({"gateway": "fe80::2", "dev": "wan1"}),
            Some(hops)
        ));
        for row in [
            json!({"gateway": "fe80::1", "dev": "wan1"}),
            json!({"gateway": "fe80::2", "dev": "wan0"}),
            json!({"gateway": "fe80::3", "dev": "wan1"}),
        ] {
            assert!(!pin(row, Some(hops)));
        }
    }
}

#[test]
fn multipath_default_with_all_dead_nexthops_is_refused() {
    let raw = br#"[{"dst":"default","nexthops":[
        {"gateway":"fe80::1","dev":"wan0","flags":["dead"]},
        {"gateway":"fe80::2","dev":"wan1","flags":["dead","linkdown"]}
    ]}]"#;
    assert!(parse_default(raw, CAPTURE).is_err());
}

#[test]
fn multipath_default_skips_unusable_nexthops() {
    let rows = json!([{"dst": "default", "nexthops": [
        {"gateway": "fe80::1", "dev": CAPTURE},
        {"gateway": "fe80::1", "dev": "lo"},
        {"gateway": "fe80::1", "dev": ""},
        {"gateway": "invalid", "dev": "wan0"},
        {"dev": "wan0"},
        {"gateway": "fe80::1", "dev": "wan0", "flags": "onlink"},
        {"gateway": "fe80::1", "dev": "wan0", "flags": [false]},
        {"gateway": "fe80::1", "dev": "wan0", "flags": ["dead"]},
        {"gateway": "fe80::2", "dev": "wan1", "flags": ["onlink"]}
    ]}]);
    assert_eq!(
        parse_default(&serde_json::to_vec(&rows).unwrap(), CAPTURE).unwrap(),
        Some(vec![("fe80::2".into(), "wan1".into())])
    );
}

#[test]
fn multipath_default_rejects_unknown_shape_and_unusable_parent() {
    for row in [
        json!({"nexthops": null}),
        json!({"nexthops": {"gateway": "fe80::1", "dev": "wan0"}}),
        json!({"nexthops": []}),
        json!({"nexthops": [null, 1, {}]}),
        json!({"gateway": "fe80::1", "dev": "wan0", "nexthops": "unknown"}),
        json!({"flags": ["dead"], "nexthops": [{"gateway": "fe80::1", "dev": "wan0"}]}),
        json!({"flags": ["linkdown"], "nexthops": [{"gateway": "fe80::1", "dev": "wan0"}]}),
        json!({"flags": "unknown", "nexthops": [{"gateway": "fe80::1", "dev": "wan0"}]}),
        json!({"type": "blackhole", "nexthops": [{"gateway": "fe80::1", "dev": "wan0"}]}),
    ] {
        assert!(parse_default(&serde_json::to_vec(&json!([row])).unwrap(), CAPTURE).is_err());
    }
}

#[test]
fn multipath_capture_only_is_an_absent_wan_default() {
    let raw = br#"[{"nexthops":[{"dev":"aegis-tun0"},{"dev":"lo"}]}]"#;
    assert_eq!(parse_default(raw, CAPTURE).unwrap(), None);
}
