use aegis_openwrt_gateway::{config::Network, policy::Policy};
use serde_json::{json, Value};

// Небольшая модель только фильтрующих выражений. Не заменяет nft/netns.
pub fn verdict(policy: &Policy, chain: &str, packet: &Value) -> &'static str {
    for row in &policy.objects {
        if row["rule"]["chain"] != chain {
            continue;
        }
        let mut matched = true;
        for expr in row["rule"]["expr"].as_array().unwrap() {
            if let Some(m) = expr.get("match") {
                let left = &m["left"];
                let key = if let Some(meta) = left.get("meta") {
                    meta["key"].as_str().unwrap().to_string()
                } else if let Some(payload) = left.get("payload") {
                    format!(
                        "{}.{}",
                        payload["protocol"].as_str().unwrap(),
                        payload["field"].as_str().unwrap()
                    )
                } else if left.get("ct").is_some() {
                    "ctmark".into()
                } else {
                    panic!("Неизвестное выражение модели: {left}")
                };
                let actual = &packet[&key];
                let expected = &m["right"];
                let eq = if let Some(prefix) = expected.get("prefix") {
                    actual
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .is_some_and(|ip| {
                            Network::new(
                                prefix["addr"].as_str().unwrap(),
                                prefix["len"].as_u64().unwrap(),
                            )
                            .unwrap()
                            .contains(ip)
                        })
                } else {
                    !actual.is_null() && actual == expected
                };
                matched &= match m["op"].as_str().unwrap() {
                    "==" => eq,
                    "!=" => !eq,
                    _ => panic!("Неизвестный оператор модели"),
                };
            } else if matched {
                if expr.get("drop").is_some() {
                    return "drop";
                }
                if expr.get("return").is_some() {
                    return "return";
                }
                panic!("Неизвестный verdict модели: {expr}");
            }
        }
    }
    "accept"
}

pub fn packet(v6: bool, uid: u32, proto: &str, port: u16) -> Value {
    let mut p = json!({"skuid":uid,"oifname":"eth1","oif":6,"ctmark":0,"mark":0});
    p[format!("{proto}.dport")] = json!(port);
    p[format!("{proto}.sport")] = json!(40000);
    p["l4proto"] = json!(proto);
    p["nfproto"] = json!(if v6 { "ipv6" } else { "ipv4" });
    let family = if v6 { "ip6" } else { "ip" };
    p[format!("{family}.saddr")] = json!(if v6 { "2001:db8:2::1" } else { "198.51.100.10" });
    p[format!("{family}.daddr")] = json!(if v6 { "2001:db8::53" } else { "192.0.2.53" });
    p
}
