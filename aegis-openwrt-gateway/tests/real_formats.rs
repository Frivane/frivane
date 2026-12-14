#[allow(dead_code)]
mod common;
mod real;
use aegis_openwrt_gateway::{config::Config, controller, devices, dns, inspect, json};
use real::*;
use serde_json::json;
use std::collections::BTreeSet;

#[test]
fn captured_peer_refuses() {
    let mut sys = captured_peer();
    assert_eq!(
        inspect::inspect(&mut sys).unwrap_err().0,
        "VPN, tunnel, VRF or unknown device type found\nНайден VPN, туннель, VRF или неизвестный тип устройства"
    );
}

#[test]
fn captured_router_passes_complete_check() {
    let mut sys = captured();
    let original = sys.responses.clone();
    let plan = inspect::inspect(&mut sys).unwrap();
    assert_eq!(sys.responses, original);
    assert!(sys.calls.iter().any(|c| c == "fw4 check"));
    assert!(sys.calls.iter().any(|c| c == "read /proc/meminfo"));
    assert!(!sys
        .calls
        .iter()
        .any(|c| c.starts_with("write ") || c.contains(" add ") || c.contains(" del ")));
    assert_eq!(plan.dns_uid, 453);
    assert_eq!(plan.uid, 454);
    assert_eq!(plan.lans.len(), 1);
    assert_eq!(plan.lans[0].device, "br-lan");
    assert_eq!(plan.lans[0].ifindex, 5);
    assert_eq!(plan.lans[0].addresses[0].to_string(), "192.168.1.1");
}

#[test]
fn captured_uci_addresses_and_netifd_agree() {
    let mut sys = captured();
    let cfg = Config::parse(&inspect::uci(&mut sys, "aegis").unwrap()).unwrap();
    let network = inspect::uci(&mut sys, "network").unwrap();
    let dump = json(&sys.responses[DUMP]).unwrap();
    let (lans, wan) = inspect::topology(&cfg, &dump).unwrap();
    assert_eq!(network["values"]["lan"]["device"], lans[0].device);
    assert_eq!(network["values"]["wan"]["proto"], "pppoe");
    assert_eq!(
        network["values"]["wan"]["device"],
        devices::pppoe_lower(&dump, "wan").unwrap().unwrap()
    );
    let addresses = json(&sys.responses["ip -j -d address show"]).unwrap();
    for interface in [&lans[0], &wan] {
        let row = addresses
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["ifname"] == interface.device)
            .unwrap();
        for address in &interface.addresses {
            assert!(row["addr_info"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["local"] == address.to_string()));
        }
    }
}

#[test]
fn captured_firewall_dhcp_services_rules_and_routes_parse() {
    let mut sys = captured();
    let firewall = inspect::uci(&mut sys, "firewall").unwrap();
    inspect::firewall(
        &firewall,
        &json(&sys.responses["nft -j list ruleset"]).unwrap(),
    )
    .unwrap();
    let cfg = Config::parse(&inspect::uci(&mut sys, "aegis").unwrap()).unwrap();
    inspect::lan_input(&firewall, &cfg).unwrap();
    inspect::dnsmasq(&inspect::uci(&mut sys, "dhcp").unwrap()).unwrap();
    assert_eq!(dns::check(&mut sys).unwrap(), 453);
    for (command, v6) in [("ip -j -4 rule show", false), ("ip -j -6 rule show", true)] {
        inspect::policy_rules(&json(&sys.responses[command]).unwrap(), v6).unwrap();
    }
    // В исходном снимке нет объектов шлюза: ветка remove только читает их.
    controller::routes(&mut sys, true).unwrap();
    assert!(!sys
        .calls
        .iter()
        .any(|c| c.contains(" add ") || c.contains(" del ")));
}

#[test]
fn captured_wan_chain_rejects_lan_parent_missing_lower_and_cycles() {
    let sys = captured();
    let links = json(&sys.responses[LINKS]).unwrap();
    let lans = BTreeSet::from(["br-lan".into(), "eth0".into()]);
    let check = |value: &serde_json::Value| {
        devices::wan(
            value.as_array().unwrap(),
            "pppoe-wan",
            Some("eth1.35"),
            &lans,
        )
    };
    check(&links).unwrap();
    for (field, value) in [
        ("link", json!("eth0")),
        ("link", json!("eth1.35")),
        ("link_index", json!(3)),
        ("link_netnsid", json!(0)),
        ("link", json!(3)),
    ] {
        let mut bad = links.clone();
        device(&mut bad, "eth1.35")[field] = value;
        assert!(check(&bad).is_err(), "{field}");
    }
    let mut missing = links.clone();
    missing
        .as_array_mut()
        .unwrap()
        .retain(|v| v["ifname"] != "eth1");
    assert!(check(&missing).is_err());
    let mut bridged = links.clone();
    device(&mut bridged, "eth1")["master"] = json!("br-lan");
    assert!(check(&bridged).is_err());
}

#[test]
fn captured_vlan_and_pppoe_transport_are_resolved() {
    let sys = captured();
    let links = json(&sys.responses[LINKS]).unwrap();
    let mut dump = json(&sys.responses[DUMP]).unwrap();
    let lans = BTreeSet::from(["br-lan".into(), "eth0".into()]);
    devices::wan(links.as_array().unwrap(), "eth1.35", None, &lans).unwrap();
    assert_eq!(
        devices::pppoe_lower(&dump, "wan").unwrap().as_deref(),
        Some("eth1.35")
    );
    let wan = dump["interface"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["interface"] == "wan")
        .unwrap();
    wan["device"] = json!("eth0");
    let lower = devices::pppoe_lower(&dump, "wan").unwrap();
    assert!(devices::wan(
        links.as_array().unwrap(),
        "pppoe-wan",
        lower.as_deref(),
        &lans
    )
    .is_err());
    dump["interface"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["interface"] == "wan")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("device");
    assert!(devices::pppoe_lower(&dump, "wan").is_err());
}

#[test]
fn captured_offloading_resolver_and_dnsmasq_additions_refuse() {
    let mut sys = captured();
    change(&mut sys, &uci("firewall"), |v| {
        v["values"]["cfg01e63d"]["flow_offloading"] = json!("1")
    });
    let firewall = inspect::uci(&mut sys, "firewall").unwrap();
    assert!(inspect::firewall(
        &firewall,
        &json(&sys.responses["nft -j list ruleset"]).unwrap()
    )
    .unwrap_err()
    .0
    .contains("offload"));
    for name in ["unbound", "https-dns-proxy", "stubby", "AdGuardHome"] {
        let mut sys = captured();
        let list = "ubus call rc list {\"skip_running_check\":true}";
        change(&mut sys, list, |v| v[name] = json!({"enabled":false}));
        let query = format!("ubus call rc list {{\"name\":\"{name}\"}}");
        let off = json!({name:{"enabled":false,"running":false}}).to_string();
        sys.responses.insert(query.clone(), off);
        assert!(dns::check(&mut sys).is_ok());
        for (state, reason) in [
            (
                json!({name:{"enabled":true,"running":false}}),
                "Another resolver is enabled",
            ),
            (
                json!({name:{"enabled":false,"running":true}}),
                "Another resolver is enabled",
            ),
            (
                json!({name:{"enabled":false}}),
                "Another resolver is enabled",
            ),
            (json!({}), "State of the other resolver was not read"),
        ] {
            sys.responses.insert(query.clone(), state.to_string());
            assert!(dns::check(&mut sys).unwrap_err().0.contains(reason));
        }
    }
    for field in ["confdir", "conf_file"] {
        let mut sys = captured();
        change(&mut sys, &uci("dhcp"), |v| {
            v["values"]["cfg01411c"][field] = json!("/tmp/extra-dns")
        });
        assert!(inspect::dnsmasq(&inspect::uci(&mut sys, "dhcp").unwrap())
            .unwrap_err()
            .0
            .starts_with("Custom dnsmasq additions are not supported\n"));
    }
}

#[test]
fn resolver_uid_is_read_from_passwd() {
    use aegis_openwrt_gateway::readiness;
    assert_eq!(dns::account(IDS).unwrap(), 453);
    assert_eq!(
        dns::account(&IDS.replace("dnsmasq:x:453:", "dnsmasq:x:1453:")).unwrap(),
        1453
    );
    assert!(dns::account(&IDS.replace("dnsmasq:x:453:", "dnsmasq:x:0:")).is_err());
    assert!(dns::account(&format!("{IDS}duplicate:x:453:453::/:/bin/false\n")).is_err());
    let sys = captured();
    assert_eq!(readiness::account(&sys.files["/etc/passwd"]).unwrap(), 454);
    let collision =
        sys.files["/etc/passwd"].replace("aegis-gateway:x:454:", "aegis-gateway:x:453:");
    assert!(readiness::account(&collision).is_err());
}
