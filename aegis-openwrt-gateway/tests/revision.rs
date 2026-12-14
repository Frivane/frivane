mod common;

use aegis_openwrt_gateway::{config, controller, policy, readiness};
use common::*;
use serde_json::{json, Value};

#[test]
fn invitation_without_masque_has_only_tcp_permission() {
    let client = CLIENT.replace("masque_server = \"192.0.2.10:443\"", "");
    let mut p = plan();
    p.pins.retain(|pin| pin.protocol == "tcp");
    assert_eq!(config::client_port(&client, &p.pins).unwrap(), p.port);
    let text = policy::build(&p, true).persistent();
    assert!(text.contains("ip daddr 192.0.2.10 tcp dport 443 return"));
    assert!(!text.contains("ip daddr 192.0.2.10 udp dport 443 return"));
    assert!(config::client_port(&client, &plan().pins).is_err());
}

#[test]
fn endpoints_are_exact_including_optional_backup_masque() {
    let client = format!(
        "{CLIENT}\n[[relay.endpoints]]\nserver = \"[2001:db8::10]:8443\"\nmasque_server = \"192.0.2.20:443\"\n"
    );
    let mut allowed = plan().pins;
    allowed.extend(
        config::pins(
            r#"[
        {"address":"2001:db8::10","port":8443,"protocol":"tcp"},
        {"address":"192.0.2.20","port":443,"protocol":"udp"}
    ]"#,
        )
        .unwrap(),
    );
    allowed.reverse();
    assert!(config::client_port(&client, &allowed).is_ok());
    allowed.pop();
    assert!(config::client_port(&client, &allowed).is_err());
}

#[test]
fn empty_extra_duplicate_or_malformed_egress_refuses() {
    assert!(config::pins("[]").is_err());
    assert!(config::client_port(CLIENT, &[]).is_err());
    let mut duplicate = plan().pins;
    duplicate.push(duplicate[0].clone());
    assert!(config::client_port(CLIENT, &duplicate).is_err());
    for bad in [
        CLIENT.replace("192.0.2.10:443", "127.0.0.1:443"),
        CLIENT.replace("192.0.2.10:443", "192.0.2.10:53"),
        CLIENT.replace("masque_server = \"192.0.2.10:443\"", "masque_server = 5"),
        format!("{CLIENT}\nendpoints = \"invalid\""),
    ] {
        assert!(config::client_port(&bad, &plan().pins).is_err());
    }
}

#[test]
fn stale_egress_file_keeps_apply_closed() {
    let mut s = Fake::default();
    s.files.insert(
        "/etc/aegis/client.toml".into(),
        CLIENT.replace("masque_server = \"192.0.2.10:443\"", ""),
    );
    assert!(controller::apply(&mut s).is_err());
    assert!(s.closed_once && !s.opened_after_close);
    assert!(!s.calls.iter().any(|call| call == "ready"));
}

fn rules(policy: &policy::Policy, chain: &str) -> Vec<Value> {
    policy
        .objects
        .iter()
        .filter(|row| row["rule"]["chain"] == chain)
        .map(|row| row["rule"]["expr"].clone())
        .collect()
}

#[test]
fn forward_deny_does_not_depend_on_state_addresses_or_fragment_headers() {
    for p in [
        policy::emergency(plan().dns_uid, &plan().lans),
        policy::build(&plan(), false),
        policy::build(&plan(), true),
    ] {
        let rows = rules(&p, "forward");
        assert_eq!(rows.last().unwrap(), &json!([{"drop":null}]));
        for row in &rows[..rows.len() - 1] {
            let expr = row.as_array().unwrap();
            assert_eq!(expr.last().unwrap(), &json!({"return":null}));
            let keys: Vec<_> = expr[..expr.len() - 1]
                .iter()
                .map(|e| e["match"]["left"]["meta"]["key"].as_str().unwrap())
                .collect();
            assert_eq!(keys, ["iifname", "iif", "oifname", "oif"]);
            assert_eq!(expr[0]["match"]["op"], "==");
            assert_eq!(expr[2]["match"]["op"], "==");
        }
    }
}

#[test]
fn router_lan_source_guard_precedes_snat_and_has_no_uid_exception() {
    for active in [false, true] {
        let p = policy::build(&plan(), active);
        let chain = p
            .objects
            .iter()
            .find(|row| row["chain"]["name"] == "source_guard")
            .unwrap();
        assert_eq!(chain["chain"]["hook"], "output");
        assert_eq!(chain["chain"]["prio"], 99);
        let rows = rules(&p, "source_guard");
        let sources = rows
            .iter()
            .filter(|row| row[0]["match"]["left"]["payload"]["field"] == "saddr")
            .count();
        assert_eq!(
            sources,
            plan()
                .lans
                .iter()
                .map(|lan| lan.networks.len())
                .sum::<usize>()
        );
        for row in rows {
            assert!(!row.to_string().contains("skuid"));
            if row[0]["match"]["left"]["payload"]["field"] == "saddr" {
                assert_eq!(row[1], json!({"drop":null}));
            } else {
                assert!([json!("lo"), json!("br-lan"), json!("br-guest")]
                    .contains(&row[0]["match"]["right"]));
            }
        }
    }
}

#[test]
fn ready_marker_cannot_supply_endpoint_or_listener() {
    let valid = json!({"pid":42,"start_time":100,"boot_id":"test-boot"});
    assert!(readiness::marker(&valid.to_string()).is_ok());
    for field in ["address", "server", "listen", "port", "uid"] {
        let mut bad = valid.clone();
        bad[field] = json!("192.0.2.99");
        assert!(readiness::marker(&bad.to_string()).is_err());
    }
    for pid in [0, 1, i32::MAX as u64 + 1] {
        let mut bad = valid.clone();
        bad["pid"] = json!(pid);
        assert!(readiness::marker(&bad.to_string()).is_err());
    }
}

#[test]
fn readiness_requires_one_wildcard_socket_of_expected_uid_and_port() {
    let row = "header\n0: 00000000:3AE8 00000000:0000 0A 0:0 00:0 0 453 0 123\n";
    let found = readiness::sockets(row, 453, 15080, true).unwrap();
    assert!(found.contains("socket:[123]"));
    for bad in [
        row.replace("00000000:3AE8", "0100007F:3AE8"),
        row.replace("453", "454"),
        row.replace("3AE8", "3AE9"),
    ] {
        assert!(readiness::sockets(&bad, 453, 15080, true).is_err());
    }
    let duplicate = format!("{row}{}", row.lines().nth(1).unwrap().replace("123", "124"));
    assert!(readiness::sockets(&duplicate, 453, 15080, true).is_err());
}
