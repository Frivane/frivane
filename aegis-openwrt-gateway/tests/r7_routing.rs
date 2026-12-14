#![cfg(unix)]
//! Запрет, который остаётся после `/etc/init.d/firewall stop`.
#[allow(dead_code)]
mod common;
use aegis_openwrt_gateway::{controller, inspect, policy, routing};
use common::{kernel::Flow, *};
use serde_json::{json, Value};

const DNS_UID: u32 = 4530;
const V4: &str = "203.0.113.9";
const V6: &str = "2001:db8:ffff::9";

fn flow<'a>(iif: &'a str, uid: u32, protocol: &'a str, dport: u16) -> Flow<'a> {
    Flow {
        iif,
        uid,
        protocol,
        dport,
        mark: 0,
    }
}

/// Ни один запрещённый путь не выбирает внешнее устройство.
fn assert_closed(sys: &Fake) {
    for (v6, outside, wan_peer) in [(false, V4, "198.51.100.1"), (true, V6, "2001:db8:2::2")] {
        let family = sys.net.family(v6);
        for address in [outside, wan_peer] {
            for iif in ["br-lan", "br-guest", "eth1", "br-unselected"] {
                for (protocol, port) in [("tcp", 443), ("udp", 443), ("udp", 53), ("icmp", 0)] {
                    let path = family.lookup(&flow(iif, 0, protocol, port), address);
                    assert_eq!(path, None, "{iif} {protocol}/{port} {address}");
                }
            }
            for (uid, protocol, port) in [
                (DNS_UID, "udp", 53),
                (DNS_UID, "tcp", 853),
                (0, "udp", 53),
                (0, "tcp", 53),
            ] {
                let path = family.lookup(&flow("lo", uid, protocol, port), address);
                assert_ne!(path.as_deref(), Some("eth1"), "uid {uid} {protocol}/{port}");
            }
        }
    }
}

#[test]
fn firewall_stop_keeps_every_external_path_closed() {
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    assert_eq!(controller::status(&mut sys).unwrap().status, "protected");
    assert_closed(&sys);
    // `fw4 stop` выполняет flush ruleset и о маршрутизации не знает.
    sys.table.clear();
    assert_closed(&sys);
    let report = controller::status(&mut sys).unwrap();
    assert_eq!(report.status, "closed");
    assert!(report.reason.starts_with("nft table is absent"));
    assert!(report.reason.contains("\nТаблица nft отсутствует"));
}

#[test]
fn early_close_without_network_already_closes_routing() {
    let mut sys = Fake::default();
    sys.responses
        .insert("ubus call network.interface dump".into(), "{}".into());
    assert!(controller::close(&mut sys).is_err());
    sys.table.clear();
    assert_closed(&sys);
    assert_eq!(controller::status(&mut sys).unwrap().status, "closed");
}

#[test]
fn unknown_resolver_account_does_not_cancel_the_barrier() {
    let mut sys = Fake::default();
    sys.files.remove("/etc/passwd");
    assert!(controller::close(&mut sys).is_err());
    sys.table.clear();
    let outside = flow("br-lan", 0, "tcp", 443);
    assert_eq!(sys.net.family(false).lookup(&outside, V4), None);
    assert_eq!(sys.net.family(true).lookup(&outside, V6), None);
}

#[test]
fn local_service_and_client_paths_survive() {
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    let (v4, v6) = (sys.net.family(false), sys.net.family(true));
    let path = |family: &kernel::Family, flow: Flow<'_>, address| family.lookup(&flow, address);
    // Между домашними сетями, ответы резолвера дому, клиент и время роутера.
    for (iif, uid, protocol, port, address, device) in [
        ("br-lan", 0, "tcp", 22, "192.168.20.5", "br-guest"),
        ("lo", DNS_UID, "udp", 40000, "192.168.10.7", "br-lan"),
        ("lo", 453, "tcp", 443, "192.0.2.10", "eth1"),
        ("lo", 0, "udp", 123, V4, "eth1"),
    ] {
        let found = path(v4, flow(iif, uid, protocol, port), address);
        assert_eq!(found.as_deref(), Some(device), "{iif} {uid} {address}");
    }
    let reply = path(v6, flow("lo", DNS_UID, "udp", 40000), "fe80::7");
    assert!(reply.is_some());
    // Первый поиск маршрута обязан удаться: nft ставит метку уже после него.
    let query = path(v4, flow("lo", DNS_UID, "udp", 53), V4);
    assert_eq!(query.as_deref(), Some("lo"));
    let marked = Flow {
        mark: policy::MARK,
        ..flow("br-lan", 0, "tcp", 443)
    };
    assert_eq!(path(v4, marked, V4).as_deref(), Some("lo"));
}

#[test]
fn every_lost_object_is_reported_and_restored() {
    let mut healthy = Fake::default();
    controller::apply(&mut healthy).unwrap();
    for v6 in [false, true] {
        let own = |row: &Value| {
            row["priority"]
                .as_u64()
                .is_some_and(|p| (14516..14600).contains(&p))
        };
        let count = healthy
            .net
            .family(v6)
            .rules
            .iter()
            .filter(|r| own(r))
            .count();
        assert_eq!(count, if v6 { 9 } else { 12 });
        for index in 0..count {
            let mut sys = Fake::default();
            controller::apply(&mut sys).unwrap();
            let rules = if v6 {
                &mut sys.net.v6.rules
            } else {
                &mut sys.net.v4.rules
            };
            let at = rules.iter().position(own).unwrap() + index;
            rules.remove(at);
            assert!(controller::status(&mut sys).is_err(), "v6={v6} {index}");
            controller::apply(&mut sys).unwrap();
            assert_eq!(controller::status(&mut sys).unwrap().status, "protected");
        }
    }
    // Перезапуск netifd стирает маршруты и правила целиком.
    healthy.net = kernel::Kernel::default();
    assert!(controller::status(&mut healthy).is_err());
    controller::apply(&mut healthy).unwrap();
    assert_closed(&healthy);
}

#[test]
fn damaged_fallback_without_nft_is_never_called_closed_or_open() {
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    sys.table.clear();
    sys.net.v4.rules.retain(|row| row["priority"] != 14599);
    assert!(controller::status(&mut sys).is_err());
}

#[test]
fn interrupted_apply_never_removes_the_forwarding_barrier() {
    let mut probe = Fake::default();
    controller::apply(&mut probe).unwrap();
    let start = probe.calls.len();
    controller::apply(&mut probe).unwrap();
    for offset in 1..=probe.calls.len() - start {
        let mut sys = Fake::default();
        controller::apply(&mut sys).unwrap();
        sys.fail_at = Some(sys.calls.len() + offset);
        assert!(controller::apply(&mut sys).is_err());
        sys.table.clear();
        assert_closed(&sys);
    }
}

#[test]
fn changed_lan_replaces_only_its_own_rules() {
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    let mut config = configuration();
    config["values"]["main"]["lan_network"] = json!(["lan"]);
    sys.responses.insert(
        "ubus call uci get {\"config\":\"aegis\"}".into(),
        config.to_string(),
    );
    controller::apply(&mut sys).unwrap();
    let family = sys.net.family(false);
    let guest = flow("br-guest", 0, "tcp", 80);
    assert_eq!(family.lookup(&guest, "192.168.10.7"), None);
    let lan = flow("br-lan", 0, "tcp", 80);
    assert_eq!(family.lookup(&lan, "192.168.20.5"), None);
    assert_eq!(controller::status(&mut sys).unwrap().status, "protected");
}

#[test]
fn repeated_apply_does_not_touch_routing() {
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    sys.calls.clear();
    controller::apply(&mut sys).unwrap();
    assert!(!sys.calls.iter().any(|call| call.contains("-batch")));
}

#[test]
fn removal_restores_the_exact_previous_routing() {
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    controller::remove(&mut sys).unwrap();
    let clean = kernel::Kernel::default();
    for v6 in [false, true] {
        assert_eq!(sys.net.family(v6).rules, clean.family(v6).rules);
        assert_eq!(sys.net.family(v6).routes, clean.family(v6).routes);
    }
    assert_eq!(controller::status(&mut sys).unwrap().status, "open");
    let before = sys.calls.len();
    controller::remove(&mut sys).unwrap();
    assert!(!sys.calls[before..].iter().any(|c| c.contains("-batch")));
}

#[test]
fn removal_after_firewall_stop_is_complete() {
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    sys.table.clear();
    controller::remove(&mut sys).unwrap();
    assert_eq!(controller::status(&mut sys).unwrap().status, "open");
    assert!(sys.net.family(false).rules.len() == 3 && sys.net.family(true).rules.len() == 2);
}

#[test]
fn foreign_objects_in_the_reserved_range_are_refused() {
    for row in [
        json!({"priority":14516,"src":"all","iif":"lo","uid_start":1,"uid_end":9,"table":"45016"}),
        json!({"priority":14519,"src":"all","iif":"lo","ipproto":"udp","dport":54,"table":"45016"}),
        json!({"priority":14530,"src":"all","iif":"br-lan","table":"100"}),
        json!({"priority":14530,"src":"10.0.0.0","srclen":8,"iif":"br-lan","table":"45016"}),
        json!({"priority":14550,"src":"all","iif":"br-lan","table":"45016"}),
        json!({"priority":14599,"src":"all","iif":"lo","action":"blackhole"}),
        json!({"priority":14599,"src":"all","not":null,"iif":"lo","table":"45016"}),
    ] {
        assert!(
            inspect::policy_rules(&json!([row]), false).is_err(),
            "{row}"
        );
        let mut sys = Fake::default();
        sys.net.v4.rules.insert(1, row.clone());
        assert!(controller::apply(&mut sys).is_err(), "{row}");
        // Чужое правило остаётся, запрет nft уже действует.
        assert!(sys.net.v4.rules.contains(&row) && sys.closed_once);
    }
    let mut sys = Fake::default();
    sys.net
        .v4
        .routes
        .push(json!({"dst":"default","dev":"eth1","table":"45016","protocol":"boot","flags":[]}));
    assert!(controller::apply(&mut sys).is_err());
}

/// Настоящие ответы ядра 25.12.6: модель обязана давать те же строки, а разбор — принимать их.
#[test]
fn live_kernel_format_is_recognized() {
    macro_rules! live {
        ($name:literal) => {
            serde_json::from_str::<Value>(include_str!(concat!(
                "fixtures/openwrt-25.12.6/",
                $name,
                ".txt"
            )))
            .unwrap()
        };
    }
    let (rules4, mut rules6) = (live!("rule4"), live!("rule6"));
    // В опыте сток стоял и для IPv6. Продукт его там не ставит и место не уступает.
    assert!(inspect::policy_rules(&rules6, true).is_err());
    let sinks = |row: &Value| row["table"] == "45017";
    assert_eq!(
        rules6
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| sinks(r))
            .count(),
        3
    );
    rules6.as_array_mut().unwrap().retain(|row| !sinks(row));
    inspect::policy_rules(&rules4, false).unwrap();
    inspect::policy_rules(&rules6, true).unwrap();
    let mut sys = Fake::default();
    let accounts = sys.files["/etc/passwd"].replace("4530", "453");
    let accounts = accounts.replace("gateway:x:453:453", "gateway:x:454:454");
    sys.files.insert("/etc/passwd".into(), accounts);
    sys.net.v4.rules = rules4.as_array().unwrap().clone();
    sys.net.v6.rules = rules6.as_array().unwrap().clone();
    sys.responses
        .insert("ubus call network.interface dump".into(), "{}".into());
    // Общие запреты живого ядра узнаются целиком: повторять их не нужно.
    assert!(controller::close(&mut sys).is_err());
    assert!(!sys.calls.iter().any(|call| call.contains("-batch")));
    for (rows, id) in [(live!("lan4"), "45016"), (live!("sink4"), "45017")] {
        let mut sys = Fake::default();
        let mut row = rows[0].clone();
        row["table"] = json!(id);
        sys.net.v4.routes.push(row);
        assert!(routing::present(&mut sys).unwrap(), "{id}");
    }
}
