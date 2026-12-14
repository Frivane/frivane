mod common;
use aegis_openwrt_gateway::{controller, policy};
use common::*;
use serde_json::json;

#[test]
fn emergency_with_existing_flowtable_never_reports_closed() {
    let mut s = Fake::default();
    assert_eq!(
        aegis_openwrt_gateway::inspect::inspect(&mut s).unwrap(),
        plan()
    );
    s.table = policy::emergency(plan().dns_uid, &plan().lans).objects;
    let mut rows = vec![
        json!({"table":{"family":"inet","name":"fw4"}}),
        json!({"flowtable":{"family":"inet","table":"fw4","name":"ft","hook":"ingress","prio":0,"dev":["eth0","eth1"]}}),
    ];
    rows.extend(s.table.clone());
    s.responses.insert(
        "nft -j list ruleset".into(),
        json!({"nftables":rows}).to_string(),
    );
    assert!(controller::status(&mut s).is_err());
}

#[test]
fn saved_closed_and_emergency_refuse_enabled_offload() {
    for emergency in [false, true] {
        for flag in ["flow_offloading", "flow_offloading_hw"] {
            let mut s = Fake::default();
            controller::close(&mut s).unwrap();
            if emergency {
                s.table = policy::emergency(plan().dns_uid, &plan().lans).objects;
            }
            let mut fw = firewall();
            fw["values"]["defaults"][flag] = json!("1");
            s.responses.insert(
                "ubus call uci get {\"config\":\"firewall\"}".into(),
                fw.to_string(),
            );
            let err = controller::status(&mut s).unwrap_err();
            assert!(err.0.starts_with("offload:"));
            assert!(!err.0.contains("closed"));
            assert!(!s.calls.iter().any(|s| s.contains("delete table inet fw4")));
        }
    }
}

#[test]
fn bridge_netfilter_refusal_retains_initial_forbid() {
    let mut s = Fake::default();
    s.files
        .insert("/sys/module/br_netfilter".into(), String::new());
    assert!(controller::close(&mut s)
        .unwrap_err()
        .0
        .starts_with("br_netfilter:"));
    assert!(s.closed_once);
}
