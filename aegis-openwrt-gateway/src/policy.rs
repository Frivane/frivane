use crate::config::{Lan, Network, Plan};
use crate::{need, Error, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const TABLE: &str = "aegis_gateway";
pub const OWNER: &str = "aegis-openwrt-gateway-v1";
pub const MARK: u32 = 0xa315;
pub const INCLUDE: &str = "/usr/share/nftables.d/ruleset-pre/90-aegis-gateway.nft";

#[derive(Clone)]
struct Expr {
    text: String,
    json: Value,
}

fn meta(key: &str, value: Value, text: &str, op: &str) -> Expr {
    Expr {
        text: format!("meta {key} {op} {text}"),
        json: json!({"match":{"op":op,"left":{"meta":{"key":key}},"right":value}}),
    }
}
fn interface(key: &str, name: &str) -> Expr {
    meta(key, json!(name), &format!("\"{name}\""), "==")
}
fn index(key: &str, lan: &Lan) -> Expr {
    meta(key, json!(lan.ifindex), &lan.ifindex.to_string(), "==")
}
fn payload(protocol: &str, field: &str, value: Value, text: &str) -> Expr {
    Expr {
        text: format!("{protocol} {field} {text}"),
        json: json!({"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":field}},"right":value}}),
    }
}
fn net(network: &Network, field: &str) -> Expr {
    let cidr = network.canonical();
    let address = cidr.split('/').next().unwrap_or("");
    let value = if network.prefix == if network.address.is_ipv4() { 32 } else { 128 } {
        json!(address)
    } else {
        json!({"prefix":{"addr":address,"len":network.prefix}})
    };
    payload(
        if network.address.is_ipv4() {
            "ip"
        } else {
            "ip6"
        },
        field,
        value,
        &cidr,
    )
}
fn protocol(value: &str) -> Expr {
    meta("l4proto", json!(value), value, "==")
}
fn verdict(value: &str) -> Expr {
    Expr {
        text: value.into(),
        json: json!({value:null}),
    }
}
fn ctmark() -> Expr {
    Expr {
        text: format!("ct mark {MARK}"),
        json: json!({"match":{"op":"==","left":{"ct":{"key":"mark"}},"right":MARK}}),
    }
}
fn setmark(ct: bool) -> Expr {
    let key = if ct { "ct" } else { "meta" };
    Expr {
        text: format!("{key} mark set {MARK}"),
        json: json!({"mangle":{"key":{key:{"key":"mark"}},"value":MARK}}),
    }
}
fn fib(kind: &str, op: &str) -> Expr {
    Expr {
        text: format!("fib daddr type {op} {kind}"),
        json: json!({"match":{"op":op,"left":{"fib":{"result":"type","flags":["daddr"]}},"right":kind}}),
    }
}
fn jump(chain: &str) -> Expr {
    Expr {
        text: format!("jump {chain}"),
        json: json!({"jump":{"target":chain}}),
    }
}

#[derive(Clone)]
pub struct Policy {
    pub objects: Vec<Value>,
    text: String,
    interfaces: BTreeMap<String, u32>,
}

impl Policy {
    fn new() -> Self {
        Self {
            interfaces: BTreeMap::new(),
            objects: vec![json!({"table":{"family":"inet","name":TABLE,"comment":OWNER}})],
            text: format!("table inet {TABLE} {{\n comment \"{OWNER}\"\n"),
        }
    }
    fn chain(&mut self, name: &str, hook: Option<(&str, i32, &str)>, rules: Vec<Vec<Expr>>) {
        let mut chain = json!({"family":"inet","table":TABLE,"name":name});
        self.text.push_str(&format!(" chain {name} {{\n"));
        if let Some((hook, priority, kind)) = hook {
            chain["type"] = json!(kind);
            chain["hook"] = json!(hook);
            chain["prio"] = json!(priority);
            chain["policy"] = json!("accept");
            self.text.push_str(&format!(
                "  type {kind} hook {hook} priority {priority}; policy accept;\n"
            ));
        }
        self.objects.push(json!({"chain":chain}));
        for rule in rules {
            self.text.push_str("  ");
            self.text.push_str(
                &rule
                    .iter()
                    .map(|e| e.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            self.text.push('\n');
            self.objects.push(json!({"rule":{"family":"inet","table":TABLE,"chain":name,"expr":rule.into_iter().map(|e| e.json).collect::<Vec<_>>()}}));
        }
        self.text.push_str(" }\n");
    }
    pub fn transaction(&self, exists: bool) -> String {
        let mut commands = Vec::new();
        if exists {
            commands.push(json!({"delete":{"table":{"family":"inet","name":TABLE}}}));
        }
        commands.extend(self.objects.iter().map(|v| json!({"add":v})));
        json!({"nftables":commands}).to_string()
    }
    pub fn persistent(&self) -> String {
        format!("# {OWNER}\ndestroy table inet {TABLE}\n{} }}\n", self.text)
    }
    pub fn verify(&self, actual: &Value) -> Result<()> {
        let rows = actual["nftables"]
            .as_array()
            .ok_or(Error("No gateway table JSON\nНет JSON таблицы шлюза"))?;
        let actual: Vec<Value> = rows
            .iter()
            .filter(|v| v.get("metainfo").is_none())
            .map(|v| normalize_interfaces(normalize(v), &self.interfaces))
            .collect();
        let expected: Vec<Value> = self
            .objects
            .iter()
            .map(|v| normalize_interfaces(normalize(v), &self.interfaces))
            .collect();
        // nft перечисляет все определения цепочек перед правилами, сохраняя порядок правил.
        for key in ["table", "chain", "rule"] {
            let a: Vec<_> = actual.iter().filter(|v| v.get(key).is_some()).collect();
            let e: Vec<_> = expected.iter().filter(|v| v.get(key).is_some()).collect();
            need(a == e, "Kernel rules differ from the expected ones\nПравила в ядре отличаются от ожидаемых")?;
        }
        need(
            actual.len() == expected.len(),
            "Gateway table has extra objects\nВ таблице шлюза есть лишние объекты",
        )
    }
}

fn normalize(value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .filter(|(k, _)| !["handle", "index"].contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), normalize(v)))
                .collect(),
        ),
        Value::Array(values) => Value::Array(values.iter().map(normalize).collect()),
        _ => value.clone(),
    }
}

fn normalize_interfaces(mut value: Value, interfaces: &BTreeMap<String, u32>) -> Value {
    if let Some(object) = value.as_object_mut() {
        if let Some(m) = object.get_mut("match") {
            if ["iif", "oif"]
                .iter()
                .any(|key| m["left"]["meta"]["key"] == *key)
            {
                if let Some(number) = m["right"].as_str().and_then(|n| interfaces.get(n)) {
                    m["right"] = json!(number);
                }
            }
        }
        for item in object.values_mut() {
            *item = normalize_interfaces(item.take(), interfaces);
        }
    } else if let Some(items) = value.as_array_mut() {
        for item in items {
            *item = normalize_interfaces(item.take(), interfaces);
        }
    }
    value
}

pub fn owned(value: &Value) -> Result<bool> {
    let rows = value["nftables"]
        .as_array()
        .ok_or(Error("No table list\nНет списка таблиц"))?;
    for row in rows {
        if row["table"]["name"] == TABLE && row["table"]["family"] == "inet" {
            need(
                row["table"]["comment"] == OWNER,
                "Table name is taken by a foreign owner\nИмя таблицы занято чужим владельцем",
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Независимый от адресов запрет нужен до чтения меняющейся конфигурации netifd.
pub fn emergency(dns_uid: u32, lans: &[Lan]) -> Policy {
    emergency_scope(Some(dns_uid), lans)
}

/// Самый первый запрет не требует ни конфигурации, ни LAN, ни netifd.
pub fn bootstrap() -> Policy {
    emergency_scope(None, &[])
}

fn emergency_scope(dns_uid: Option<u32>, lans: &[Lan]) -> Policy {
    let mut policy = Policy::new();
    policy.chain(
        "forward",
        Some(("forward", -10, "filter")),
        vec![vec![verdict("drop")]],
    );
    policy.chain(
        "source_guard",
        Some(("output", 99, "filter")),
        source_guard(lans),
    );
    policy.chain(
        "dns_closed",
        Some(("output", 100, "filter")),
        dns_output(dns_uid, lans),
    );
    policy.chain(
        "reply_guard",
        Some(("postrouting", 110, "filter")),
        vec![
            vec![ctmark(), interface("oifname", "lo"), verdict("return")],
            vec![ctmark(), verdict("drop")],
        ],
    );
    policy
}

pub fn build(plan: &Plan, active: bool) -> Policy {
    let mut policy = Policy::new();
    policy.interfaces = plan
        .lans
        .iter()
        .map(|l| (l.device.clone(), l.ifindex))
        .collect();
    let mut forward = Vec::new();
    for source in &plan.lans {
        for destination in &plan.lans {
            forward.push(vec![
                interface("iifname", &source.device),
                index("iif", source),
                interface("oifname", &destination.device),
                index("oif", destination),
                verdict("return"),
            ]);
        }
    }
    forward.push(vec![verdict("drop")]);
    policy.chain("forward", Some(("forward", -10, "filter")), forward);
    policy.chain(
        "source_guard",
        Some(("output", 99, "filter")),
        source_guard(&plan.lans),
    );
    policy.chain(
        "client_output",
        Some(("output", 100, "filter")),
        output(plan),
    );
    // Повторная проверка после возможного SNAT; возврат ответов при исчезновении LAN не уходит на WAN.
    let mut post = Vec::new();
    for lan in &plan.lans {
        post.push(vec![
            ctmark(),
            interface("oifname", &lan.device),
            index("oif", lan),
            verdict("return"),
        ]);
    }
    post.push(vec![
        ctmark(),
        interface("oifname", "lo"),
        verdict("return"),
    ]);
    post.push(vec![ctmark(), verdict("drop")]);
    post.extend(output(plan));
    policy.chain("reply_guard", Some(("postrouting", 110, "filter")), post);
    let mut input = Vec::new();
    for proto in ["tcp", "udp"] {
        // TPROXY сохраняет исходный порт; прямое обращение к служебному порту запрещено.
        input.push(vec![
            payload(proto, "dport", json!(plan.port), &plan.port.to_string()),
            meta("mark", json!(MARK), &MARK.to_string(), "!="),
            verdict("drop"),
        ]);
    }
    policy.chain("listener_guard", Some(("input", -10, "filter")), input);
    if active {
        capture(&mut policy, plan);
    }
    policy
}

// OUTPUT видит исходный адрес до SNAT. Локальный пакет с адресом LAN
// нельзя выпускать через WAN, даже если его UID не принадлежит клиенту.
fn source_guard(lans: &[Lan]) -> Vec<Vec<Expr>> {
    let mut rules = vec![vec![interface("oifname", "lo"), verdict("return")]];
    for lan in lans {
        for router_address in &lan.addresses {
            let address = Network {
                address: *router_address,
                prefix: if router_address.is_ipv4() { 32 } else { 128 },
            };
            rules.push(vec![
                interface("oifname", &lan.device),
                net(&address, "saddr"),
                verdict("return"),
            ]);
        }
    }
    for lan in lans {
        for network in &lan.networks {
            rules.push(vec![net(network, "saddr"), verdict("drop")]);
        }
    }
    rules
}

fn output(plan: &Plan) -> Vec<Vec<Expr>> {
    let uid = || meta("skuid", json!(plan.uid), &plan.uid.to_string(), "==");
    let mut rules = dns_output(Some(plan.dns_uid), &plan.lans);
    for lan in &plan.lans {
        for network in &lan.networks {
            rules.push(vec![
                uid(),
                ctmark(),
                interface("oifname", &lan.device),
                index("oif", lan),
                net(network, "daddr"),
                verdict("return"),
            ]);
        }
    }
    rules.push(vec![
        uid(),
        ctmark(),
        interface("oifname", "lo"),
        verdict("return"),
    ]);
    for pin in &plan.pins {
        rules.push(vec![
            uid(),
            payload(
                if pin.address.is_ipv4() { "ip" } else { "ip6" },
                "daddr",
                json!(pin.address.to_string()),
                &pin.address.to_string(),
            ),
            payload(
                &pin.protocol,
                "dport",
                json!(pin.port),
                &pin.port.to_string(),
            ),
            verdict("return"),
        ]);
    }
    rules.push(vec![uid(), verdict("drop")]);
    rules
}

fn capture(policy: &mut Policy, plan: &Plan) {
    let mut target = vec![
        vec![fib("local", "=="), verdict("return")],
        vec![fib("unicast", "!="), verdict("return")],
    ];
    for lan in &plan.lans {
        for network in &lan.networks {
            target.push(vec![net(network, "daddr"), verdict("return")]);
        }
    }
    for proto in ["tcp", "udp"] {
        target.push(vec![
            protocol(proto),
            Expr {
                text: format!("tproxy to :{}", plan.port),
                json: json!({"tproxy":{"port":plan.port}}),
            },
            setmark(true),
            setmark(false),
            verdict("return"),
        ]);
    }
    policy.chain("capture", None, target);
    let mut prerouting = Vec::new();
    for lan in &plan.lans {
        for network in lan.networks.iter().filter(|n| n.address.is_ipv4()) {
            prerouting.push(vec![
                interface("iifname", &lan.device),
                index("iif", lan),
                net(network, "saddr"),
                jump("capture"),
            ]);
        }
    }
    // Марку DNS могут поставить только наши OUTPUT правила. Клиент исключён до маркировки.
    prerouting.push(vec![
        interface("iifname", "lo"),
        meta("mark", json!(MARK), &MARK.to_string(), "=="),
        jump("capture_dns"),
    ]);
    policy.chain("capture_dns", None, dns_capture(plan));
    policy.chain(
        "prerouting",
        Some(("prerouting", -151, "filter")),
        prerouting,
    );
    let mut route = vec![
        vec![
            meta("skuid", json!(plan.uid), &plan.uid.to_string(), "=="),
            Expr {
                text: "meta mark set 0".into(),
                json: json!({"mangle":{"key":{"meta":{"key":"mark"}},"value":0}}),
            },
            verdict("return"),
        ],
        vec![fib("local", "=="), verdict("return")],
    ];
    for lan in &plan.lans {
        for network in &lan.networks {
            route.push(vec![net(network, "daddr"), verdict("return")]);
        }
    }
    for proto in ["tcp", "udp"] {
        route.push(vec![
            meta("nfproto", json!("ipv4"), "ipv4", "=="),
            payload(proto, "dport", json!(53), "53"),
            setmark(false),
        ]);
    }
    policy.chain("dns_route", Some(("output", -151, "route")), route);
}

fn dns_capture(plan: &Plan) -> Vec<Vec<Expr>> {
    let mut rules: Vec<_> = ["tcp", "udp"]
        .iter()
        .map(|p| {
            vec![
                payload(p, "dport", json!(53), "53"),
                Expr {
                    text: format!("tproxy to :{}", plan.port),
                    json: json!({"tproxy":{"port":plan.port}}),
                },
                setmark(true),
                setmark(false),
                verdict("return"),
            ]
        })
        .collect();
    // Нет listener — нельзя доставить исходный внешний DNS локальному dnsmasq.
    rules.push(vec![verdict("drop")]);
    rules
}

// Все порты и обе семьи. Разрешение DNS через туннель идёт через loopback;
// нестандартный внешний upstream не получает исключения по номеру порта.
fn resolver_output(uid: u32, lans: &[Lan]) -> Vec<Vec<Expr>> {
    let owner = || meta("skuid", json!(uid), &uid.to_string(), "==");
    let mut rules = vec![vec![owner(), interface("oifname", "lo"), verdict("return")]];
    for lan in lans {
        for network in &lan.networks {
            rules.push(vec![
                owner(),
                interface("oifname", &lan.device),
                net(network, "daddr"),
                verdict("return"),
            ]);
        }
        for (sport, dport) in [(67, 68), (547, 546)] {
            rules.push(vec![
                owner(),
                interface("oifname", &lan.device),
                payload("udp", "sport", json!(sport), &sport.to_string()),
                payload("udp", "dport", json!(dport), &dport.to_string()),
                verdict("return"),
            ]);
        }
    }
    rules.push(vec![owner(), verdict("drop")]);
    rules
}

// Единый инвариант всех состояний: внешний TCP/UDP 53 закрыт для всех UID
// и обеих семей. Loopback остаётся для DNS через TPROXY и локального dnsmasq.
fn dns_output(uid: Option<u32>, lans: &[Lan]) -> Vec<Vec<Expr>> {
    let mut rules = Vec::new();
    for lan in lans {
        for network in &lan.networks {
            for proto in ["tcp", "udp"] {
                rules.push(vec![
                    interface("oifname", &lan.device),
                    net(network, "daddr"),
                    payload(proto, "dport", json!(53), "53"),
                    verdict("return"),
                ]);
            }
        }
    }
    for proto in ["tcp", "udp"] {
        rules.push(vec![
            payload(proto, "dport", json!(53), "53"),
            meta("oifname", json!("lo"), "\"lo\"", "!="),
            verdict("drop"),
        ]);
    }
    if let Some(uid) = uid {
        rules.extend(resolver_output(uid, lans));
    }
    rules
}
