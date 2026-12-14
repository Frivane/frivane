//! Начальный запрет в S19 (находка OW-1 независимой проверки 12.12.2026): без netifd и UCI
//! close отказывает, поэтому init ставит запрет командой early и регистрирует сторожа.
mod common;
use aegis_openwrt_gateway::{controller, policy, routing};
use common::*;
use serde_json::json;

/// Ранний S19: нет netifd, нет RPC uci. Любой вызов ubus в Fake без ответа — паника.
fn early_boot() -> Fake {
    let mut sys = Fake::default();
    sys.responses.retain(|key, _| !key.starts_with("ubus "));
    sys
}

#[test]
fn early_closes_without_netifd_and_uci() {
    let mut sys = early_boot();
    controller::early(&mut sys).unwrap();
    assert!(sys.closed_once, "Начальный запрет не установлен");
    assert!(
        !sys.calls.iter().any(|c| c.starts_with("ubus ")),
        "{:?}",
        sys.calls
    );
    assert!(sys.files[policy::INCLUDE].starts_with(&format!("# {}\n", policy::OWNER)));
    assert!(policy::bootstrap()
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
    assert!(routing::barrier_holds(&mut sys).unwrap());
}

#[test]
fn guard_finishes_close_when_network_appears() {
    // Тот же boot: close пока отказывает, запрет early остаётся; когда netifd и uci
    // появились, apply сторожа доводит до protected без промежуточного открытия.
    let mut sys = early_boot();
    controller::early(&mut sys).unwrap();
    // netifd и rpc uci ещё не отвечают: пустые ответы (неизвестный вызов в Fake — паника).
    for key in Fake::default()
        .responses
        .keys()
        .filter(|k| k.starts_with("ubus "))
    {
        sys.responses.insert(key.clone(), "{}".into());
    }
    assert!(controller::close(&mut sys).is_err());
    assert!(policy::bootstrap()
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
    let ready = Fake::default();
    sys.responses = ready.responses;
    controller::apply(&mut sys).unwrap();
    assert!(policy::build(&plan(), true)
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
    assert!(!sys.opened_after_close);
}

#[test]
fn early_keeps_existing_generation() {
    // Повторный старт службы не заменяет уточнённый запрет минимальным.
    let mut sys = Fake::default();
    controller::close(&mut sys).unwrap();
    sys.responses.retain(|key, _| !key.starts_with("ubus "));
    sys.calls.clear();
    controller::early(&mut sys).unwrap();
    assert!(
        !sys.calls.iter().any(|c| c == "nft -j -f -"),
        "{:?}",
        sys.calls
    );
    assert!(policy::build(&plan(), false)
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
}

#[test]
fn early_failure_is_reported() {
    // Отказ самой установки запрета не превращается в успех.
    let mut probe = early_boot();
    controller::early(&mut probe).unwrap();
    let install = probe.calls.iter().position(|c| c == "nft -j -f -").unwrap();
    let mut sys = early_boot();
    sys.fail_at = Some(install + 1);
    assert!(controller::early(&mut sys).is_err());
    let mut sys = early_boot();
    sys.files
        .insert(policy::INCLUDE.into(), "# чужой файл\n".into());
    assert!(controller::early(&mut sys).is_err());
}

#[test]
fn early_retires_flowtable_without_latching_fault() {
    let mut sys = early_boot();
    controller::early(&mut sys).unwrap();
    let mut objects = vec![json!({"table":{"family":"inet","name":"fw4"}})];
    objects.extend(sys.table.clone());
    objects.push(json!({"flowtable":{"family":"inet","table":"fw4","name":"ft"}}));
    sys.responses.insert(
        "nft -j list ruleset".into(),
        json!({"nftables":objects}).to_string(),
    );
    controller::early(&mut sys).unwrap();
    let rules: serde_json::Value =
        serde_json::from_str(&sys.responses["nft -j list ruleset"]).unwrap();
    assert!(rules["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v.get("flowtable").is_none()));
    assert!(!sys
        .files
        .contains_key(aegis_openwrt_gateway::containment::FAULT));
}

#[test]
fn seal_closes_without_uci_and_netifd() {
    // Путь восстановления (control recover -> seal) тоже не зависит от uci и netifd.
    let mut sys = Fake::default();
    controller::apply(&mut sys).unwrap();
    sys.responses.retain(|key, _| !key.starts_with("ubus "));
    sys.calls.clear();
    controller::seal(&mut sys).unwrap();
    assert!(
        !sys.calls.iter().any(|c| c.starts_with("ubus ")),
        "{:?}",
        sys.calls
    );
    assert!(policy::bootstrap()
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
    assert!(sys.files[policy::INCLUDE].starts_with(&format!("# {}\n", policy::OWNER)));
    assert!(routing::barrier_holds(&mut sys).unwrap());
}

#[test]
fn seal_reports_latched_offload_fault() {
    // Защёлкнутая ошибка ускорения не превращается в успех; запрет при этом стоит.
    let mut sys = early_boot();
    sys.files.insert(
        aegis_openwrt_gateway::containment::FAULT.into(),
        "fault\n".into(),
    );
    assert!(controller::seal(&mut sys).is_err());
    assert!(policy::bootstrap()
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
}
