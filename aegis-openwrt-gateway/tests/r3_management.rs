mod common;
mod packet;
use aegis_openwrt_gateway::policy;
use common::*;
use serde_json::json;

#[test]
fn local_replies_survive_ifindex_replacement() {
    assert_eq!(
        aegis_openwrt_gateway::inspect::inspect(&mut Fake::default()).unwrap(),
        plan()
    );
    for active in [false, true] {
        let rules = policy::build(&plan(), active);
        for (proto, sport, dport) in [
            ("tcp", 22, 40000),
            ("tcp", 443, 40000),
            ("udp", 67, 68),
            ("udp", 53, 40000),
        ] {
            let mut p = packet::packet(false, 0, proto, dport);
            p["oifname"] = json!("br-lan");
            p["oif"] = json!(99);
            p["ip.saddr"] = json!("192.168.10.1");
            p["ip.daddr"] = json!("192.168.10.2");
            p[format!("{proto}.sport")] = json!(sport);
            assert_ne!(packet::verdict(&rules, "source_guard", &p), "drop");
            p["oifname"] = json!("eth1");
            assert_eq!(packet::verdict(&rules, "source_guard", &p), "drop");
        }
    }
}

#[test]
fn every_installed_generation_retains_management_after_recreation() {
    use aegis_openwrt_gateway::controller;
    let mut complete = Fake::default();
    controller::apply(&mut complete).unwrap();
    for fail_at in 1..=complete.calls.len() {
        let mut s = Fake::default();
        controller::apply(&mut s).unwrap();
        s.calls.clear();
        s.fail_at = Some(fail_at);
        let _ = controller::apply(&mut s);
        let mut rules = policy::build(&plan(), false);
        rules.objects = s.table;
        let mut p = packet::packet(false, 0, "tcp", 40000);
        p["oifname"] = json!("br-lan");
        p["oif"] = json!(99);
        p["ip.saddr"] = json!("192.168.10.1");
        p["ip.daddr"] = json!("192.168.10.2");
        p["tcp.sport"] = json!(22);
        for chain in ["source_guard", "client_output", "dns_closed", "reply_guard"] {
            assert_ne!(
                packet::verdict(&rules, chain, &p),
                "drop",
                "Шаг {fail_at}, цепочка {chain}"
            );
        }
        p["ip.saddr"] = json!("192.168.10.99");
        if rules
            .objects
            .iter()
            .any(|o| o["chain"]["name"] == "source_guard")
        {
            assert_eq!(packet::verdict(&rules, "source_guard", &p), "drop");
        }
    }
}

#[test]
fn delegated_prefix_is_not_a_router_source_address() {
    use aegis_openwrt_gateway::{config::Config, inspect};
    let mut dump = network();
    dump["interface"][0]["ipv6-prefix-assignment"] =
        json!([{"address":"fd00:2::","mask":64,"local-address":{"address":"fd00:2::1","mask":64}}]);
    let (lans, _) = inspect::topology(&Config::parse(&configuration()).unwrap(), &dump).unwrap();
    let mut saved = plan();
    saved.lans = lans;
    for rules in [
        policy::build(&saved, false),
        policy::emergency(saved.dns_uid, &saved.lans),
    ] {
        let mut p = packet::packet(true, 0, "tcp", 40000);
        p["oifname"] = json!("br-lan");
        p["ip6.saddr"] = json!("fd00:2::");
        assert_eq!(packet::verdict(&rules, "source_guard", &p), "drop");
        p["ip6.saddr"] = json!("fd00:2::1");
        assert_eq!(packet::verdict(&rules, "source_guard", &p), "return");
    }
}
