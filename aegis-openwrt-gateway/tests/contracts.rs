#![cfg(unix)]
mod common;
use aegis_openwrt_gateway::{config, controller, inspect, policy, readiness};
use common::*;
use serde_json::{json, Value};

#[test]
fn accepted_platform_and_plan() {
    assert_eq!(inspect::inspect(&mut Fake::default()).unwrap(), plan());
}
#[test]
fn refuses_non_openwrt() {
    assert!(inspect::version("ID=debian\nVERSION_ID=26.1").is_err());
}
#[test]
fn refuses_old_and_unknown_versions() {
    for version in [
        "21.02", "23.05", "24.09", "24.11", "25.11", "SNAPSHOT", "25", "x.12",
    ] {
        assert!(inspect::version(&format!("ID=openwrt\nVERSION_ID={version}")).is_err());
    }
    for (version, branch) in [("24.10.8", "6.6."), ("25.12.6", "6.12.")] {
        let release = format!("ID=openwrt\nVERSION_ID=\"{version}\"");
        assert_eq!(inspect::version(&release), Ok(branch));
    }
}
#[test]
fn kernel_must_belong_to_the_release() {
    for (version, kernel, accepted) in [
        ("24.10.8", "6.6.144\n", true),
        ("24.10.8", "6.12.112\n", false),
        ("25.12.6", "6.6.144\n", false),
        ("25.12.6", "6.1.112\n", false),
    ] {
        let mut system = Fake::default();
        system.files.insert(
            "/etc/os-release".into(),
            format!("ID=openwrt\nVERSION_ID=\"{version}\"\n"),
        );
        system
            .files
            .insert("/proc/sys/kernel/osrelease".into(), kernel.into());
        assert_eq!(
            inspect::inspect(&mut system).is_ok(),
            accepted,
            "{version} {kernel}"
        );
    }
}
#[test]
fn refuses_software_offloading() {
    let mut v = firewall();
    v["values"]["defaults"]["flow_offloading"] = json!("1");
    assert!(inspect::firewall(
        &v,
        &json!({"nftables":[{"table":{"family":"inet","name":"fw4"}}]})
    )
    .is_err());
}
#[test]
fn refuses_hardware_offloading() {
    let mut v = firewall();
    v["values"]["defaults"]["flow_offloading_hw"] = json!("1");
    assert!(inspect::firewall(
        &v,
        &json!({"nftables":[{"table":{"family":"inet","name":"fw4"}}]})
    )
    .is_err());
}
#[test]
fn refuses_live_flowtable() {
    assert!(inspect::firewall(
        &firewall(),
        &json!({"nftables":[{"table":{"family":"inet","name":"fw4"}},{"flowtable":{"name":"ft"}}]})
    )
    .is_err());
}
#[test]
fn refuses_missing_modules() {
    let mut s = Fake {
        modules: false,
        ..Fake::default()
    };
    assert!(inspect::inspect(&mut s).is_err());
}
#[test]
fn refuses_missing_nft_and_fw4() {
    for command in ["nft --version", "fw4 check"] {
        let mut healthy = Fake::default();
        inspect::inspect(&mut healthy).unwrap();
        let index = healthy.calls.iter().position(|v| v == command).unwrap() + 1;
        let mut broken = Fake {
            fail_at: Some(index),
            ..Fake::default()
        };
        assert!(inspect::inspect(&mut broken).is_err());
    }
}
#[test]
fn refuses_same_network_and_device() {
    let mut cfg = configuration();
    cfg["values"]["main"]["wan_network"] = json!("lan");
    assert!(config::Config::parse(&cfg).is_err());
    let mut n = network();
    n["interface"][2]["l3_device"] = json!("br-lan");
    assert!(inspect::topology(&config::Config::parse(&configuration()).unwrap(), &n).is_err());
}
#[test]
fn refuses_overlapping_ipv4_and_ipv6() {
    for (field, addr) in [
        ("ipv4-address", "192.168.10.2"),
        ("ipv6-address", "fd00:1::2"),
    ] {
        let mut n = network();
        n["interface"][2][field][0]["address"] = json!(addr);
        assert!(inspect::topology(&config::Config::parse(&configuration()).unwrap(), &n).is_err());
    }
}
#[test]
fn refuses_wan_in_lan_bridge() {
    let mut s = Fake::default();
    let mut links: Value = serde_json::from_str(&s.responses["ip -j -d link show"]).unwrap();
    links[3]["master"] = json!("br-lan");
    s.responses
        .insert("ip -j -d link show".into(), links.to_string());
    assert!(inspect::inspect(&mut s).unwrap_err().0.contains("WAN"));
}

#[test]
fn refuses_foreign_vpn() {
    let mut n = network();
    n["interface"][2]["proto"] = json!("wireguard");
    assert!(inspect::topology(&config::Config::parse(&configuration()).unwrap(), &n).is_err());
}
#[test]
fn refuses_mwan3_and_pbr() {
    for path in ["/etc/config/mwan3", "/etc/config/pbr"] {
        let mut s = Fake::default();
        s.files.insert(path.into(), String::new());
        assert!(inspect::inspect(&mut s).is_err());
    }
}
#[test]
fn refuses_foreign_policy_routing() {
    assert!(
        inspect::policy_rules(&json!([{"priority":100,"src":"all","table":100}]), false).is_err()
    );
}
#[test]
fn refuses_missing_memory_unknown_kernel_and_disabled_includes() {
    let mut s = Fake::default();
    s.files
        .insert("/proc/meminfo".into(), "MemAvailable: 1 kB".into());
    assert!(inspect::inspect(&mut s).is_err());
    s = Fake::default();
    s.files
        .insert("/proc/sys/kernel/osrelease".into(), "5.4.0".into());
    assert!(inspect::inspect(&mut s).is_err());
    let mut fw = firewall();
    fw["values"]["defaults"]["auto_includes"] = json!("0");
    assert!(inspect::firewall(
        &fw,
        &json!({"nftables":[{"table":{"family":"inet","name":"fw4"}}]})
    )
    .is_err());
}
#[test]
fn rejects_unsafe_inputs_without_echoing_them() {
    for name in ["", "x\";drop", "$(id)", "-a", "a/b", "a\nb"] {
        assert!(config::name(name).is_err());
    }
    assert!(config::Network::new("192.0.2.1", 33).is_err());
    assert!(config::pins("[secret]")
        .unwrap_err()
        .0
        .find("secret")
        .is_none());
}
#[test]
fn refuses_ipv6_tunnel_and_disabled_configuration() {
    for (field, value) in [("ipv6", "tunnel"), ("enabled", "0")] {
        let mut c = configuration();
        c["values"]["main"][field] = json!(value);
        assert!(config::Config::parse(&c).is_err());
    }
}
#[test]
fn enforces_relay_only_and_numeric_pins() {
    let p = plan();
    assert_eq!(config::client_port(CLIENT, &p.pins).unwrap(), 15080);
    for bad in [
        CLIENT.replace("mode = \"relay\"", "mode = \"auto\""),
        CLIENT.replace("allow_fallback = false", "allow_fallback = true"),
        CLIENT.replace("linux_tproxy", "linux_redirect"),
        CLIENT.replace("required", "preview"),
        CLIENT.replace("192.0.2.10:443", "example.invalid:443"),
    ] {
        assert!(config::client_port(&bad, &p.pins).is_err());
    }
}
#[test]
fn refuses_dnsmasq_nonstandard_upstream() {
    assert!(inspect::dnsmasq(
        &json!({"values":{"dns":{".type":"dnsmasq","server":["127.0.0.1#5053"]}}})
    )
    .is_err());
}
#[test]
fn check_is_read_only() {
    let mut s = Fake::default();
    inspect::inspect(&mut s).unwrap();
    assert!(!s
        .calls
        .iter()
        .any(|c| c.starts_with("write ") || c.contains(" -f ") || c.contains(" add ")));
}
#[test]
fn close_precedes_capture_and_readiness() {
    let mut s = Fake::default();
    controller::apply(&mut s).unwrap();
    assert!(s.closed_once && !s.opened_after_close);
    let first = s.calls.iter().position(|s| s == "nft -j -f -").unwrap();
    let ready = s.calls.iter().position(|s| s == "ready").unwrap();
    assert!(first < ready);
    assert_eq!(controller::status(&mut s).unwrap().status, "protected");
}
#[test]
fn interruption_at_every_step_keeps_forward_deny() {
    let mut healthy = Fake::default();
    controller::apply(&mut healthy).unwrap();
    let total = healthy.calls.len();
    for index in 1..=total {
        let mut s = Fake {
            fail_at: Some(index),
            ..Fake::default()
        };
        assert!(controller::apply(&mut s).is_err(), "шаг {index}");
        assert!(!s.opened_after_close, "шаг {index}");
        if s.closed_once {
            assert!(s
                .table
                .iter()
                .any(|o| o["rule"]["chain"] == "forward"
                    && o["rule"]["expr"] == json!([{"drop":null}])));
        }
        assert!(!s
            .calls
            .iter()
            .any(|c| c == "nft delete table inet aegis_gateway"));
    }
    println!("Проверено точек обрыва: {total}");
}
#[test]
fn unready_client_remains_closed() {
    let mut s = Fake {
        client_ready: false,
        ..Fake::default()
    };
    assert!(controller::apply(&mut s).is_err());
    assert_eq!(controller::status(&mut s).unwrap().status, "closed");
}
#[test]
fn fw4_reload_retains_closed_policy() {
    let mut s = Fake::default();
    controller::apply(&mut s).unwrap();
    s.table = policy::build(&plan(), false).objects;
    assert_eq!(controller::status(&mut s).unwrap().status, "closed");
}
#[test]
fn network_restart_and_wan_address_change_cannot_open_forwarding() {
    let before = policy::build(&plan(), false).persistent();
    let mut n = network();
    n["interface"][2]["ipv4-address"][0]["address"] = json!("203.0.113.4");
    n["interface"][2]["l3_device"] = json!("new-wan");
    let (mut lans, _) =
        inspect::topology(&config::Config::parse(&configuration()).unwrap(), &n).unwrap();
    let mut p = plan();
    lans[0].ifindex = p.lans[0].ifindex;
    lans[1].ifindex = p.lans[1].ifindex;
    p.lans = lans;
    assert_eq!(before, policy::build(&p, false).persistent());
}
#[test]
fn no_forward_rule_can_allow_lan_to_wan() {
    for active in [false, true] {
        let p = policy::build(&plan(), active);
        let forward: Vec<_> = p
            .objects
            .iter()
            .filter(|o| o["rule"]["chain"] == "forward")
            .collect();
        assert_eq!(forward.len(), 5);
        for rule in &forward[..4] {
            let expr = rule["rule"]["expr"].as_array().unwrap();
            assert_eq!(expr[4], json!({"return":null}));
            for e in [&expr[0], &expr[2]] {
                assert!([json!("br-lan"), json!("br-guest")].contains(&e["match"]["right"]));
            }
        }
        assert_eq!(forward[4]["rule"]["expr"], json!([{"drop":null}]));
        assert!(!p.persistent().contains("ct state"));
        assert!(!p.persistent().contains("masquerade"));
    }
}
#[test]
fn exact_readback_rejects_each_changed_or_missing_object() {
    let p = policy::build(&plan(), true);
    p.verify(&json!({"nftables":p.objects})).unwrap();
    for i in 0..p.objects.len() {
        let mut rows = p.objects.clone();
        rows.remove(i);
        assert!(p.verify(&json!({"nftables":rows})).is_err());
    }
    let mut rows = p.objects.clone();
    rows.push(json!({"rule":{"family":"inet","table":"aegis_gateway","chain":"forward","expr":[{"accept":null}]}}));
    assert!(p.verify(&json!({"nftables":rows})).is_err());
}
#[test]
fn transaction_is_single_batch_without_flush_ruleset() {
    let p = policy::build(&plan(), true);
    let v: Value = serde_json::from_str(&p.transaction(true)).unwrap();
    assert_eq!(v["nftables"][0]["delete"]["table"]["name"], "aegis_gateway");
    assert!(!p.persistent().contains("flush ruleset"));
}
#[test]
fn server_exception_is_uid_and_endpoint_scoped_and_dns_skips_client() {
    let text = policy::build(&plan(), true).persistent();
    assert!(text.contains("meta skuid == 453 ip daddr 192.0.2.10 tcp dport 443 return"));
    assert!(text.contains("meta skuid == 453 drop"));
    assert!(text.contains("type route hook output priority -151"));
    assert!(text.contains("meta skuid == 453 meta mark set 0 return"));
    assert!(text.contains("capture_dns"));
}
#[test]
fn status_rejects_dead_client_and_forged_table() {
    let mut s = Fake::default();
    controller::apply(&mut s).unwrap();
    s.client_ready = false;
    assert!(controller::status(&mut s).is_err());
    s.client_ready = true;
    s.table.pop();
    assert!(controller::status(&mut s).is_err());
}
#[test]
fn remove_deletes_only_owned_objects() {
    let mut s = Fake::default();
    controller::apply(&mut s).unwrap();
    controller::remove(&mut s).unwrap();
    assert_eq!(controller::status(&mut s).unwrap().status, "open");
    assert!(s
        .calls
        .iter()
        .any(|v| v == "nft delete table inet aegis_gateway"));
    assert!(!s.calls.iter().any(|v| v.contains("flush")));
}
#[test]
fn foreign_names_are_never_adopted() {
    assert!(policy::owned(&json!({"nftables":[{"table":{"family":"inet","name":"aegis_gateway","comment":"foreign"}}]})).is_err());
    let mut s = Fake::default();
    s.files.insert(policy::INCLUDE.into(), "foreign".into());
    assert!(controller::close(&mut s).is_err());
    assert!(s.closed_once);
}
#[test]
fn account_and_process_identity_are_strict() {
    assert!(readiness::account("aegis-gateway:x:0:0::/:/bin/false").is_err());
    assert!(readiness::account(
        "aegis-gateway:x:453:453::/:/bin/false\nother:x:453:453::/:/bin/false"
    )
    .is_err());
    assert!(readiness::start_time("broken").is_err());
    assert!(readiness::sockets("header\nbroken", 453, 15080, true).is_err());
}

#[test]
fn export_syntax_fixtures_when_requested() {
    if let Some(path) = std::env::var_os("AEGIS_NFT_FIXTURES") {
        let path = std::path::Path::new(&path);
        std::fs::create_dir_all(path).unwrap();
        for (name, p) in [
            ("closed", policy::build(&plan(), false)),
            ("protected", policy::build(&plan(), true)),
            ("emergency", policy::emergency(plan().dns_uid, &plan().lans)),
        ] {
            std::fs::write(path.join(format!("{name}.nft")), p.persistent()).unwrap();
            std::fs::write(path.join(format!("{name}.json")), p.transaction(false)).unwrap();
        }
    }
}

#[test]
fn malformed_saved_prefix_refuses_without_panicking() {
    let mut p = plan();
    p.lans[0].networks[0].prefix = 255;
    assert!(p.validate().is_err());
}
#[test]
fn firewall_offload_modules_are_rejected() {
    for module in ["mtkhnat", "shortcut_fe", "fast_classifier"] {
        let mut s = Fake::default();
        s.files
            .insert(format!("/sys/module/{module}"), String::new());
        assert!(inspect::inspect(&mut s).is_err());
    }
}
#[test]
fn ipv6_wan_alias_overlap_is_rejected() {
    let mut n = network();
    n["interface"].as_array_mut().unwrap().push(json!({"interface":"wan6","up":true,"proto":"dhcpv6","l3_device":"eth1","ipv4-address":[],"ipv6-address":[{"address":"fd00:1::2","mask":64}]}));
    assert!(inspect::topology(&config::Config::parse(&configuration()).unwrap(), &n).is_err());
}
#[test]
fn client_preflight_contract_requires_profile_and_mark() {
    for bad in [
        CLIENT.replace("transparent_privileged", "output_only_safe"),
        CLIENT.replace("default_mark = 41749", "default_mark = 0"),
    ] {
        assert!(config::client_port(&bad, &plan().pins).is_err());
    }
}
#[test]
fn failed_reapply_never_removes_previous_deny() {
    let mut baseline = Fake::default();
    controller::apply(&mut baseline).unwrap();
    let mut probe = Fake::default();
    controller::apply(&mut probe).unwrap();
    let start = probe.calls.len();
    controller::apply(&mut probe).unwrap();
    for offset in 1..=probe.calls.len() - start {
        let mut s = Fake::default();
        controller::apply(&mut s).unwrap();
        s.fail_at = Some(s.calls.len() + offset);
        assert!(controller::apply(&mut s).is_err());
        assert!(s.closed_once && !s.opened_after_close);
        assert!(!s.table.is_empty());
    }
}

#[test]
fn recreated_lan_has_no_old_forwarding_permission() {
    let original = plan();
    let mut replacement = original.clone();
    replacement.lans[0].ifindex += 100;
    assert_ne!(
        policy::build(&original, false).persistent(),
        policy::build(&replacement, false).persistent()
    );
    let old = policy::build(&original, true);
    assert!(old
        .verify(&json!({"nftables":policy::build(&replacement,true).objects}))
        .is_err());
}
#[test]
fn strict_reverse_path_filter_refuses() {
    let mut s = Fake::default();
    s.files
        .insert("/proc/sys/net/ipv4/conf/all/rp_filter".into(), "1".into());
    assert!(inspect::inspect(&mut s).is_err());
}

#[test]
fn fw4_input_rejection_does_not_claim_usable_capture() {
    let cfg = config::Config::parse(&configuration()).unwrap();
    let mut fw = firewall();
    fw["values"]["lan_zone"]["input"] = json!("REJECT");
    assert!(inspect::lan_input(&fw, &cfg).is_err());
}
#[test]
fn failed_dns_tproxy_cannot_fall_into_local_resolver() {
    let p = policy::build(&plan(), true);
    let dns: Vec<_> = p
        .objects
        .iter()
        .filter(|v| v["rule"]["chain"] == "capture_dns")
        .collect();
    assert_eq!(dns.last().unwrap()["rule"]["expr"], json!([{"drop":null}]));
}
