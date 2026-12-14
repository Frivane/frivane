mod common;
mod packet;
use aegis_openwrt_gateway::{controller, dns, policy};
use common::*;
use serde_json::json;

#[test]
fn r2_1_first_drop_survives_missing_netifd_and_broken_config() {
    for key in [
        "ubus call network.interface dump",
        "ubus call uci get {\"config\":\"aegis\"}",
    ] {
        let mut sys = Fake::default();
        sys.responses.insert(key.into(), "{}".into());
        assert!(controller::close(&mut sys).is_err());
        assert!(sys.closed_once, "Первый запрет не установлен");
        assert!(sys.files.contains_key(policy::INCLUDE));
        let install = sys.calls.iter().position(|v| v == "nft -j -f -").unwrap();
        let read = sys.calls.iter().position(|v| v == key).unwrap();
        assert!(install < read);
    }
}

#[test]
fn r2_2_all_generations_share_external_dns_invariant() {
    let plan = plan();
    for (policy, chain) in [
        (policy::bootstrap(), "dns_closed"),
        (policy::emergency(plan.dns_uid, &plan.lans), "dns_closed"),
        (policy::build(&plan, false), "client_output"),
        (policy::build(&plan, true), "client_output"),
    ] {
        for uid in [0, plan.uid, plan.dns_uid, 65534] {
            for v6 in [false, true] {
                for proto in ["tcp", "udp"] {
                    assert_eq!(
                        packet::verdict(&policy, chain, &packet::packet(v6, uid, proto, 53)),
                        "drop"
                    );
                }
            }
        }
    }
}

#[test]
fn r2_3_active_protection_attempts_to_retire_flowtable() {
    let mut sys = Fake::default();
    controller::close(&mut sys).unwrap();
    let mut objects = sys.table.clone();
    objects.push(json!({"flowtable":{"family":"inet","table":"fw4","name":"ft"}}));
    sys.responses.insert(
        "nft -j list ruleset".into(),
        json!({"nftables":objects}).to_string(),
    );
    sys.calls.clear();
    assert!(controller::close(&mut sys).is_err());
    // Существующая закрытая генерация сохраняется, fastpath удаляется отдельно.
    assert!(sys.calls.iter().any(|v| v == "nft -j -f -"));
    assert!(policy::build(&plan(), false)
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
    let rules: serde_json::Value =
        serde_json::from_str(&sys.responses["nft -j list ruleset"]).unwrap();
    assert!(rules["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v.get("flowtable").is_none()));
    assert!(sys
        .files
        .contains_key(aegis_openwrt_gateway::containment::FAULT));
}

#[test]
fn dns_check_refuses_unattested_running_instances() {
    let mut sys = Fake::default();
    sys.responses.insert(
        "ubus call service list {\"name\":\"dnsmasq\"}".into(),
        json!({"dnsmasq":{"instances":{"cfg":{"running":true,"pid":123}}}}).to_string(),
    );
    sys.files.insert(
        "/proc/123/status".into(),
        "Name:\tdnsmasq\nUid:\t0\t0\t0\t0\n".into(),
    );
    assert!(dns::check(&mut sys).is_err());
}

#[test]
fn reload_closed_generation_recovers_without_reload_loop() {
    for ready in [true, false] {
        let mut sys = Fake::default();
        controller::apply(&mut sys).unwrap();
        // fw4 читает сохранённую закрытую генерацию без capture.
        sys.table = policy::build(&plan(), false).objects;
        sys.client_ready = ready;
        sys.calls.clear();
        assert_eq!(controller::apply(&mut sys).is_ok(), ready);
        assert!(policy::build(&plan(), ready)
            .verify(&json!({"nftables":sys.table}))
            .is_ok());
        assert!(!sys
            .calls
            .iter()
            .any(|c| ["fw4 reload", "fw4 start", "fw4 stop"].contains(&c.as_str())));
        assert!(!sys.opened_after_close);
    }
}

#[test]
fn early_missing_uci_does_not_latch_offload_across_entire_boot() {
    let mut sys = Fake::default();
    let key = "ubus call uci get {\"config\":\"firewall\"}";
    sys.responses.insert(key.into(), "{}".into());
    assert!(controller::close(&mut sys).is_err());
    assert!(sys.closed_once);
    assert!(!sys
        .files
        .contains_key(aegis_openwrt_gateway::containment::FAULT));
    sys.responses.insert(key.into(), firewall().to_string());
    controller::apply(&mut sys).unwrap();
}
