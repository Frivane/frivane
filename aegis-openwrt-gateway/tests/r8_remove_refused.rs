//! Голый `remove` при включённой защите (13.12.2026): отказ с командой инструкции,
//! запрет и захват остаются; после выключения владельцем запрет снимается.
mod common;
use aegis_openwrt_gateway::controller::{self, Ensured, REMOVE_REFUSED};
use aegis_openwrt_gateway::policy;
use common::*;
use serde_json::json;

fn protected() -> Fake {
    let mut sys = Fake::default();
    assert!(matches!(
        controller::ensure(&mut sys).unwrap(),
        Ensured::Applied(ref r) if r.status == "protected"
    ));
    sys.calls.clear();
    sys
}

fn set_enabled(sys: &mut Fake, value: &str) {
    let mut cfg = configuration();
    cfg["values"]["main"]["enabled"] = json!(value);
    sys.responses.insert(
        format!("ubus call uci get {}", json!({"config":"aegis"})),
        cfg.to_string(),
    );
}

#[test]
fn bare_remove_while_enabled_is_refused_and_stays_protected() {
    let mut sys = protected();
    let error = controller::remove_requested(&mut sys).unwrap_err();
    assert_eq!(error.0, REMOVE_REFUSED);
    assert!(error
        .0
        .contains("aegis-openwrt-control disable --allow-direct"));
    assert!(
        !sys.calls.iter().any(|c| c.starts_with("nft delete")
            || c.starts_with("remove ")
            || c.starts_with("ip ")),
        "{:?}",
        sys.calls
    );
    assert!(policy::build(&plan(), true)
        .verify(&json!({"nftables":sys.table}))
        .is_ok());
    assert_eq!(controller::status(&mut sys).unwrap().status, "protected");
}

#[test]
fn unreadable_configuration_refuses_remove() {
    let mut sys = protected();
    sys.responses.insert(
        format!("ubus call uci get {}", json!({"config":"aegis"})),
        "не json".into(),
    );
    assert!(controller::remove_requested(&mut sys).is_err());
    assert!(!sys.calls.iter().any(|c| c.starts_with("nft delete")));
}

#[test]
fn remove_after_owner_disable_clears_everything() {
    let mut sys = protected();
    set_enabled(&mut sys, "0");
    controller::remove_requested(&mut sys).unwrap();
    assert!(!sys
        .table
        .iter()
        .any(|item| item.to_string().contains("aegis_gateway")));
}
