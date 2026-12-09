use super::*;
use serde_json::json;

fn policy() -> serde_json::Value {
    let mut rows = vec![];
    for (name, hook, priority) in [
        ("output", "output", i32::MAX),
        ("postroute", "postrouting", i32::MAX),
        ("forward", "forward", 10),
    ] {
        rows.push(
            json!({"chain": {"family":"inet", "table":"aegis_device_guard",
            "name": name, "type":"filter", "hook":hook, "prio":priority, "policy":"drop"}}),
        );
    }
    rows.push(
        json!({"rule": {"family":"inet", "table":"aegis_device_guard",
        "chain":"output", "handle":7, "expr":[
            {"match":{"op":"==", "left":{"socket":{"key":"cgroupv2"}},
                "right":"system.slice/aegis-client.service"}},
            {"counter":{"packets":0,"bytes":0}}, {"accept":null}]}}),
    );
    json!({"nftables":rows})
}

const PATH: &str = "system.slice/aegis-client.service";
const TEXT: &str =
    "socket cgroupv2 level 2 \"system.slice/aegis-client.service\" counter accept # handle 7\n";

#[test]
fn guard_requires_both_families_final_drop_and_current_cgroup() {
    assert!(guard::validate(&policy(), TEXT, PATH, 42).is_ok());
    for chain in 0..3 {
        let mut policy = policy();
        policy["nftables"][chain]["chain"]["policy"] = json!("accept");
        assert!(guard::validate(&policy, TEXT, PATH, 42).is_err());
    }
    for text in [
        "",
        &TEXT.replace("level 2", "level 1"),
        &TEXT.replace("handle 7", "handle 8"),
    ] {
        assert!(guard::validate(&policy(), text, PATH, 42).is_err());
    }
    assert!(guard::validate(&policy(), TEXT, "system.slice/other.service", 42).is_err());
}

#[test]
fn destination_or_unconditional_exemptions_do_not_prove_worker_authority() {
    let mut document = policy();
    document["nftables"][3]["rule"]["expr"] = json!([
        {"match":{"op":"==", "left":{"payload":{"protocol":"ip","field":"daddr"}},
            "right":"192.0.2.1"}}, {"accept":null}]);
    assert!(guard::validate(&document, TEXT, PATH, 42).is_err());
    document["nftables"][3]["rule"]["expr"] = json!([{"accept":null}]);
    assert!(guard::validate(&document, TEXT, PATH, 42).is_err());
}

#[test]
fn numeric_cgroup_readback_still_requires_the_exact_text_level_and_handle() {
    let mut document = policy();
    document["nftables"][3]["rule"]["expr"][0]["match"]["right"] = json!(42);
    assert!(guard::validate(
        &document,
        "socket cgroupv2 level 2 42 accept # handle 7",
        PATH,
        42
    )
    .is_ok());
    assert!(guard::validate(
        &document,
        "socket cgroupv2 level 1 42 accept # handle 7",
        PATH,
        42
    )
    .is_err());
}

#[test]
fn failed_startup_pin_does_not_disclose_the_relay_address() {
    struct Refuse;
    impl super::super::WanRouteOps for Refuse {
        fn add(&mut self, _: &str) -> bool {
            false
        }
        fn del(&mut self, _: &str) -> bool {
            true
        }
    }
    let address = "2001:db8::17".parse().unwrap();
    let error = super::super::install_wan_excludes(
        None,
        "2001:db8::1",
        "wan0",
        &[address],
        &mut Refuse,
        &mut vec![],
    )
    .unwrap_err();
    assert!(error.starts_with("BLOCKED_BY_RELAY_LOOP"));
    assert!(!error.contains(&address.to_string()));
    assert!(!error.contains("2001:db8"));
}
