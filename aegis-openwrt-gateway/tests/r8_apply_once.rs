//! Шаг 4 (12.12.2026): apply после ожидания замка пропускается только по фактам,
//! и на один apply приходится одна проверка `fw4 check`.
mod common;
use aegis_openwrt_gateway::controller::{self, Ensured};
use aegis_openwrt_gateway::{inspect, policy};
use common::*;
use serde_json::json;

const APPLIED: &str = "/var/run/aegis/gateway-applied.json";
const STATE: &str = "/var/run/aegis/gateway-plan.json";

fn protected() -> Fake {
    let mut sys = Fake::default();
    assert!(matches!(
        controller::ensure(&mut sys).unwrap(),
        Ensured::Applied(ref r) if r.status == "protected"
    ));
    sys.calls.clear();
    sys
}

fn transactions(sys: &Fake) -> usize {
    sys.calls.iter().filter(|c| *c == "nft -j -f -").count()
}

fn fw4_checks(sys: &Fake) -> usize {
    sys.calls.iter().filter(|c| *c == "fw4 check").count()
}

#[test]
fn confirmed_protected_skips_apply() {
    let mut sys = protected();
    let ensured = controller::ensure(&mut sys).unwrap();
    assert!(matches!(ensured, Ensured::Kept(ref r) if r.status == "protected"));
    assert_eq!(transactions(&sys), 0, "{:?}", sys.calls);
    assert!(!sys.calls.iter().any(|c| c.starts_with("write ")));
    assert!(policy::build(&plan(), true)
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
}

#[test]
fn stale_protected_with_changed_configuration_runs_apply() {
    let mut sys = protected();
    // Сохранённое и применённое поколения совпадают, правила захвата на месте:
    // «protected» выглядит как раньше, но запрошенная конфигурация уже другая.
    let changed = json!({"values":{"main":{".type":"gateway","enabled":"1","lan_network":["lan"],"wan_network":"wan","ipv6":"block"}}});
    sys.responses.insert(
        format!("ubus call uci get {}", json!({"config":"aegis"})),
        changed.to_string(),
    );
    assert!(controller::status(&mut sys).is_err());
    sys.calls.clear();
    let ensured = controller::ensure(&mut sys).unwrap();
    assert!(matches!(ensured, Ensured::Applied(ref r) if r.status == "protected"));
    assert!(transactions(&sys) > 0, "{:?}", sys.calls);
    let saved: aegis_openwrt_gateway::config::Plan =
        serde_json::from_str(&sys.files[STATE]).unwrap();
    assert_eq!(saved.lans.len(), 1);
    assert_eq!(sys.files[STATE], sys.files[APPLIED]);
    assert!(policy::build(&saved, true)
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
    assert!(!sys.opened_after_close);
}

#[test]
fn other_applied_generation_runs_apply() {
    for applied in [None, Some("{}".to_string())] {
        let mut sys = protected();
        match &applied {
            None => {
                sys.files.remove(APPLIED);
            }
            Some(text) => {
                sys.files.insert(APPLIED.into(), text.clone());
            }
        }
        assert_eq!(controller::status(&mut sys).unwrap().status, "protected");
        sys.calls.clear();
        assert!(matches!(
            controller::ensure(&mut sys).unwrap(),
            Ensured::Applied(_)
        ));
        assert!(transactions(&sys) > 0, "{applied:?}");
        assert_eq!(sys.files[STATE], sys.files[APPLIED]);
    }
}

#[test]
fn missing_capture_rules_run_apply() {
    // Событие сети: close опустил шлюз до closed, поколение файлов прежнее.
    let mut sys = protected();
    controller::close(&mut sys).unwrap();
    sys.calls.clear();
    assert!(matches!(
        controller::ensure(&mut sys).unwrap(),
        Ensured::Applied(ref r) if r.status == "protected"
    ));
    assert!(transactions(&sys) > 0);
}

#[test]
fn one_fw4_check_per_apply() {
    let mut sys = protected();
    controller::close(&mut sys).unwrap();
    sys.calls.clear();
    controller::ensure(&mut sys).unwrap();
    assert_eq!(fw4_checks(&sys), 1, "{:?}", sys.calls);
}

#[test]
fn changed_firewall_is_checked_again() {
    let mut sys = Fake::default();
    let (_, checked) = inspect::inspect_with(&mut sys, None).unwrap();
    assert_eq!(fw4_checks(&sys), 1);
    inspect::inspect_with(&mut sys, Some(&checked)).unwrap();
    assert_eq!(fw4_checks(&sys), 1, "та же конфигурация firewall");
    let other = json!({"values":{"defaults":{".type":"defaults"}}});
    inspect::inspect_with(&mut sys, Some(&other)).unwrap();
    assert_eq!(fw4_checks(&sys), 2, "другая конфигурация firewall");
}
