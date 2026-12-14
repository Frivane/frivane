//! Закрытость нельзя вывести из FORWARD при работающем ускорителе.
use crate::system::System;
use crate::{inspect, need, Error, Result};
use serde_json::Value;

pub fn configuration(config: &Value, rules: &Value) -> Result<()> {
    let rows = config["values"]
        .as_object()
        .ok_or(Error("offload: no fw4 settings\noffload: нет настроек fw4"))?;
    let defaults: Vec<_> = rows.values().filter(|v| v[".type"] == "defaults").collect();
    need(
        defaults.len() == 1,
        "offload: ambiguous fw4 settings\noffload: неоднозначные настройки fw4",
    )?;
    for key in ["flow_offloading", "flow_offloading_hw"] {
        need(
            defaults[0][key].is_null() || defaults[0][key] == "0",
            "offload: acceleration is enabled or its state is unknown\noffload: ускорение включено или его состояние неизвестно",
        )?;
    }
    let objects = rules["nftables"].as_array().ok_or(Error(
        "offload: no ruleset snapshot\noffload: нет снимка ruleset",
    ))?;
    need(
        !objects.iter().any(|o| o.get("flowtable").is_some()),
        "offload: flowtable detected; fast path shutdown is not confirmed\noffload: обнаружена flowtable; прекращение быстрого пути не подтверждено",
    )
}

pub fn bridge(sys: &impl System) -> Result<()> {
    need(
        !sys.exists("/sys/module/br_netfilter"),
        "br_netfilter: bridge IP hooks are not supported; disable the module explicitly\nbr_netfilter: мостовые IP hooks не поддержаны; отключите модуль явно",
    )
}

pub fn check(sys: &mut impl System, rules: &Value) -> Result<()> {
    configuration(&inspect::uci(sys, "firewall")?, rules)?;
    for module in ["mtkhnat", "shortcut_fe", "fast_classifier"] {
        need(
            !sys.exists(&format!("/sys/module/{module}")),
            "offload: a separate hardware or software accelerator detected\noffload: обнаружен отдельный аппаратный или программный ускоритель",
        )?;
    }
    bridge(sys)
}
