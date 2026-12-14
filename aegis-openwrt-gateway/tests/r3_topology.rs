mod common;
use aegis_openwrt_gateway::inspect;
use common::*;
use serde_json::{json, Value};

#[test]
fn same_namespace_vlan_link_name_is_supported() {
    let mut s = Fake::default();
    assert_eq!(inspect::inspect(&mut s).unwrap(), plan());
    let mut net = network();
    net["interface"][2]["l3_device"] = json!("eth1.100");
    s.responses
        .insert("ubus call network.interface dump".into(), net.to_string());
    let mut links: Value = serde_json::from_str(&s.responses["ip -j -d link show"]).unwrap();
    links.as_array_mut().unwrap().push(json!({"ifname":"eth1.100","ifindex":7,"link":"eth1","linkinfo":{"info_kind":"vlan","info_data":{"id":100,"protocol":"802.1Q"}}}));
    s.responses
        .insert("ip -j -d link show".into(), links.to_string());
    assert!(inspect::inspect(&mut s).is_ok());
}

#[test]
fn full_wan_chain_refuses_lan_parent_cycles_and_foreign_namespace() {
    use aegis_openwrt_gateway::devices;
    use std::collections::BTreeSet;
    let lans = BTreeSet::from(["lan0".into()]);
    let good = json!([
        {"ifname":"pppoe-wan","ifindex":10,"link_type":"ppp"},
        {"ifname":"wan.100.200","ifindex":9,"link":"wan.100","linkinfo":{"info_kind":"vlan"}},
        {"ifname":"wan.100","ifindex":8,"link":"wan0","linkinfo":{"info_kind":"vlan"}},
        {"ifname":"wan0","ifindex":7,"link_type":"ether"}
    ]);
    assert!(devices::wan(
        good.as_array().unwrap(),
        "pppoe-wan",
        Some("wan.100.200"),
        &lans
    )
    .is_ok());
    for (index, field, value) in [
        (2, "link", json!("lan0")),
        (2, "link", json!("wan.100.200")),
        (3, "master", json!("br-lan")),
        (2, "link_index", json!(7)),
        (2, "link_netnsid", json!(0)),
        (2, "link", json!(7)),
    ] {
        let mut bad = good.clone();
        bad[index][field] = value;
        assert!(devices::wan(
            bad.as_array().unwrap(),
            "pppoe-wan",
            Some("wan.100.200"),
            &lans
        )
        .is_err());
    }
    let mut missing = good.clone();
    missing.as_array_mut().unwrap().pop();
    assert!(devices::wan(
        missing.as_array().unwrap(),
        "pppoe-wan",
        Some("wan.100.200"),
        &lans
    )
    .is_err());
}

#[test]
fn inspect_pppoe_over_vlan_checks_netifd_transport() {
    let mut s = Fake::default();
    let mut dump = network();
    dump["interface"][2]["proto"] = json!("pppoe");
    dump["interface"][2]["l3_device"] = json!("pppoe-wan");
    dump["interface"][2]["device"] = json!("eth1.100");
    s.responses
        .insert("ubus call network.interface dump".into(), dump.to_string());
    let mut links: Value = serde_json::from_str(&s.responses["ip -j -d link show"]).unwrap();
    links.as_array_mut().unwrap().extend([
        json!({"ifname":"eth1.100","ifindex":7,"link":"eth1","link_type":"ether","linkinfo":{"info_kind":"vlan"}}),
        json!({"ifname":"pppoe-wan","ifindex":8,"link_type":"ppp","linkinfo":{"info_kind":"ppp"}})
    ]);
    s.responses
        .insert("ip -j -d link show".into(), links.to_string());
    assert!(inspect::inspect(&mut s).is_ok());
    dump["interface"][2]["device"] = json!("eth0");
    s.responses
        .insert("ubus call network.interface dump".into(), dump.to_string());
    assert!(inspect::inspect(&mut s).is_err());
}
