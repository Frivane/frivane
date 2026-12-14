mod packet;
use aegis_openwrt_gateway::{containment, policy, resolver_runtime};
use serde_json::{json, Value};

fn snapshot(uid: u32) -> Value {
    json!([{"pid":100, "uids":[uid,uid,uid,uid], "socket_uids":[uid,uid]}])
}
fn services() -> Value {
    json!({"dnsmasq":{"instances":{"cfg":{"running":true,"pid":100}}}})
}

#[test]
fn running_dnsmasq_requires_every_process_and_socket_owner() {
    assert!(resolver_runtime::verify(&snapshot(4530), &services(), 4530).is_ok());
    for value in [json!([]), json!(null), snapshot(0)] {
        assert!(resolver_runtime::verify(&value, &services(), 4530).is_err());
    }
    for key in ["uids", "socket_uids"] {
        for value in [
            json!([]),
            json!([4530, null]),
            json!([4530, 0]),
            json!(null),
        ] {
            let mut s = snapshot(4530);
            s[0][key] = value;
            assert!(resolver_runtime::verify(&s, &services(), 4530).is_err());
        }
    }
    let mut s = snapshot(4530);
    s.as_array_mut()
        .unwrap()
        .push(json!({"pid":101,"uids":[4530,4530,4530,4530],"socket_uids":[4530]}));
    assert!(resolver_runtime::verify(&s, &services(), 4530).is_err());
    assert!(resolver_runtime::parse_uids("Uid:\t0\t1\t2\n").is_err());
}

#[test]
fn flowtable_references_are_removed_before_object_in_one_batch() {
    let rules = json!({"nftables":[
        {"flowtable":{"family":"inet","table":"fw4","name":"ft"}},
        {"rule":{"family":"inet","table":"fw4","chain":"forward","handle":17,"expr":[{"flow":{"op":"add","flowtable":"@ft"}}]}},
        {"rule":{"family":"inet","table":"fw4","chain":"input","handle":18,"expr":[{"accept":null}]}}
    ]});
    let batch: Value =
        serde_json::from_str(&containment::retirement(&rules).unwrap().unwrap()).unwrap();
    assert_eq!(batch["nftables"].as_array().unwrap().len(), 2);
    assert_eq!(batch["nftables"][0]["delete"]["rule"]["handle"], 17);
    assert_eq!(batch["nftables"][1]["delete"]["flowtable"]["name"], "ft");
    assert!(containment::retirement(&json!({"nftables":[]}))
        .unwrap()
        .is_none());
}

#[test]
fn first_policy_keeps_management_and_shares_dns_forbid() {
    let bootstrap = policy::bootstrap();
    for (proto, sport, dport) in [("tcp", 22, 40000), ("udp", 67, 68), ("udp", 547, 546)] {
        let mut packet = packet::packet(false, 4530, proto, dport);
        packet["oifname"] = json!("br-lan");
        packet[format!("{proto}.sport")] = json!(sport);
        for chain in ["dns_closed", "source_guard", "reply_guard"] {
            assert_ne!(packet::verdict(&bootstrap, chain, &packet), "drop");
        }
    }
}

#[test]
fn jailed_dnsmasq_uses_its_own_uid_and_procd_ancestor() {
    let mut processes = snapshot(4530);
    processes[0]["parents"] = json!([90, 50]);
    let mut procd = services();
    procd["dnsmasq"]["instances"]["cfg"]["pid"] = json!(50);
    assert!(resolver_runtime::verify(&processes, &procd, 4530).is_ok());
    processes[0]["socket_uids"] = json!([0]);
    assert!(resolver_runtime::verify(&processes, &procd, 4530).is_err());
    processes[0]["socket_uids"] = json!([4530]);
    processes[0]["parents"] = json!([80]);
    assert!(resolver_runtime::verify(&processes, &procd, 4530).is_err());
}
