//! Удаление fastpath после запрета. Это не подтверждение очистки аппаратных потоков.
use crate::{json, need, system::System, Error, Result};
use serde_json::{json, Value};

pub const FAULT: &str = "/var/run/aegis/fastpath-error";
pub const REBOOT: &str = "offload: protection is not confirmed; turn off acceleration and reboot the router to break existing connections\noffload: защита не подтверждена; выключите ускорение и перезагрузите роутер для разрыва прежних соединений";

pub fn retirement(rules: &Value) -> Result<Option<String>> {
    let rows = rules["nftables"]
        .as_array()
        .ok_or(Error("No fastpath snapshot\nНет снимка fastpath"))?;
    let flows: Vec<_> = rows.iter().filter_map(|row| row.get("flowtable")).collect();
    if flows.is_empty() {
        return Ok(None);
    }
    let mut batch = Vec::new();
    for row in rows.iter().filter_map(|row| row.get("rule")) {
        let uses_flow = row["expr"]
            .as_array()
            .is_some_and(|expr| expr.iter().any(|e| e.get("flow").is_some()));
        if uses_flow {
            need(
                row["handle"].as_u64().is_some(),
                "No fastpath rule handle\nНет handle правила fastpath",
            )?;
            batch.push(json!({"delete":{"rule":{
                "family":row["family"], "table":row["table"], "chain":row["chain"], "handle":row["handle"]
            }}}));
        }
    }
    for flow in flows {
        need(
            flow["family"].is_string() && flow["table"].is_string() && flow["name"].is_string(),
            "Unknown fastpath object\nНеизвестный объект fastpath",
        )?;
        batch.push(json!({"delete":{"flowtable":{
            "family":flow["family"], "table":flow["table"], "name":flow["name"]
        }}}));
    }
    Ok(Some(json!({"nftables":batch}).to_string()))
}

/// Ошибка остаётся до перезагрузки даже после удаления объекта из ruleset.
pub fn enforce(sys: &mut impl System, rules: &Value) -> Result<()> {
    let result = crate::fastpath::check(sys, rules);
    enforce_checked(sys, rules, result)
}

pub(crate) fn enforce_checked(
    sys: &mut impl System,
    rules: &Value,
    result: Result<()>,
) -> Result<()> {
    if result.is_err() {
        let batch = retirement(rules)?;
        // В S19aegis RPC uci ещё может отсутствовать. Неготовность не является
        // свидетельством прежнего ускорения и не должна защёлкивать ошибку на каждый boot.
        let confirmed = batch.is_some() || acceleration_configured(sys);
        let saved = if confirmed {
            sys.write_atomic(FAULT, "Reboot the router after disabling acceleration.\n\nПерезагрузите роутер после отключения ускорения.\n")
        } else {
            Ok(())
        };
        if let Some(batch) = batch {
            sys.run("nft", &["-j", "-f", "-"], Some(&batch))?;
            let current = json(&sys.run("nft", &["-j", "list", "ruleset"], None)?)?;
            need(retirement(&current)?.is_none(), REBOOT)?;
        }
        saved?;
        return result;
    }
    need(!sys.exists(FAULT), REBOOT)
}

fn acceleration_configured(sys: &mut impl System) -> bool {
    if ["mtkhnat", "shortcut_fe", "fast_classifier"]
        .iter()
        .any(|name| sys.exists(&format!("/sys/module/{name}")))
    {
        return true;
    }
    crate::inspect::uci(sys, "firewall")
        .ok()
        .is_some_and(|config| {
            config["values"].as_object().is_some_and(|values| {
                values.values().any(|row| {
                    row[".type"] == "defaults"
                        && ["flow_offloading", "flow_offloading_hw"]
                            .iter()
                            .any(|key| row[*key] == "1")
                })
            })
        })
}
