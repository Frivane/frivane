mod common;
mod packet;
use aegis_openwrt_gateway::{inspect, policy};
use common::*;
use serde_json::json;

#[test]
fn resolver_cannot_use_external_nonstandard_ports() {
    let mut sys = Fake::default();
    let plan = inspect::inspect(&mut sys).unwrap();
    for active in [false, true] {
        let rules = policy::build(&plan, active);
        for v6 in [false, true] {
            for proto in ["tcp", "udp"] {
                for port in [853, 443, 5353] {
                    let p = packet::packet(v6, 4530, proto, port);
                    assert_eq!(
                        packet::verdict(&rules, "client_output", &p),
                        "drop",
                        "{v6} {proto} {port}"
                    );
                }
            }
        }
    }
}

#[test]
fn unexpected_dnsmasq_server_types_are_rejected() {
    for server in [json!("192.0.2.53"), json!(7), json!({}), json!([7])] {
        assert!(
            inspect::dnsmasq(&json!({"values":{"dns":{".type":"dnsmasq","server":server}}}))
                .is_err()
        );
    }
}

#[test]
fn local_forwarded_dns_survives_postrouting() {
    for active in [false, true] {
        let rules = policy::build(&plan(), active);
        let mut p = packet::packet(false, 0, "udp", 53);
        p["skuid"] = serde_json::Value::Null;
        p["oifname"] = json!("br-guest");
        p["oif"] = json!(4);
        p["ip.saddr"] = json!("192.168.10.2");
        p["ip.daddr"] = json!("192.168.20.53");
        assert_ne!(packet::verdict(&rules, "reply_guard", &p), "drop");
    }
}

#[test]
fn resolver_local_replies_and_wan_dhcp_client_remain_allowed() {
    for rules in [
        policy::emergency(plan().dns_uid, &plan().lans),
        policy::build(&plan(), false),
        policy::build(&plan(), true),
    ] {
        let chain = if rules
            .objects
            .iter()
            .any(|o| o["chain"]["name"] == "dns_closed")
        {
            "dns_closed"
        } else {
            "client_output"
        };
        let mut p = packet::packet(false, 4530, "udp", 68);
        p["oifname"] = json!("br-lan");
        p["udp.sport"] = json!(67);
        p["ip.daddr"] = json!("255.255.255.255");
        assert_ne!(packet::verdict(&rules, chain, &p), "drop");
        p["ip.daddr"] = json!("192.168.10.2");
        p["udp.dport"] = json!(40000);
        p["udp.sport"] = json!(53);
        assert_ne!(packet::verdict(&rules, chain, &p), "drop");
        let mut wan = packet::packet(false, 0, "udp", 67);
        wan["udp.sport"] = json!(68);
        assert_ne!(packet::verdict(&rules, chain, &wan), "drop");
    }
}

#[test]
fn enabled_or_running_alternative_resolvers_refuse() {
    use aegis_openwrt_gateway::dns;
    for name in ["unbound", "https-dns-proxy", "stubby", "AdGuardHome"] {
        for state in [
            json!({"enabled":true,"running":false}),
            json!({"enabled":false,"running":true}),
            json!({"enabled":"0","running":false}),
        ] {
            assert!(dns::other_resolvers(&json!({name:state})).is_err());
        }
        assert!(dns::other_resolvers(&json!({name:{"enabled":false,"running":false}})).is_ok());
    }
    for passwd in [
        "dnsmasq:x:0:0::/:/bin/false",
        "dnsmasq:x:12:12::/:/bin/false\nother:x:12:12::/:/bin/false",
    ] {
        assert!(dns::account(passwd).is_err());
    }
}

#[test]
fn explicit_remove_does_not_require_enabled_configuration_or_resolver() {
    use aegis_openwrt_gateway::controller;
    let mut s = Fake::default();
    controller::apply(&mut s).unwrap();
    s.responses.insert(
        "ubus call uci get {\"config\":\"aegis\"}".into(),
        "{}".into(),
    );
    s.files.remove("/etc/passwd");
    controller::remove(&mut s).unwrap();
    assert!(s.table.is_empty());
}
