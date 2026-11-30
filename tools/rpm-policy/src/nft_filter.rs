//! Закрытая грамматика выражений filter-only. Неизвестная операция — отказ.
use crate::{Error, Result};
use serde_json::Value;

fn object(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|v| v.len() == keys.len() && keys.iter().all(|k| v.contains_key(*k)))
}

fn operand(value: &Value) -> bool {
    if object(value, &["meta"]) {
        let meta = &value["meta"];
        return object(meta, &["key"])
            && matches!(
                meta["key"].as_str(),
                Some("l4proto" | "nfproto" | "iifname" | "oifname" | "iif" | "oif" | "mark")
            );
    }
    if object(value, &["ct"]) {
        let ct = &value["ct"];
        return object(ct, &["key"])
            && matches!(ct["key"].as_str(), Some("state" | "status" | "direction"));
    }
    if object(value, &["payload"]) {
        let p = &value["payload"];
        return object(p, &["protocol", "field"])
            && matches!(
                p["protocol"].as_str(),
                Some("ip" | "ip6" | "tcp" | "udp" | "icmp" | "icmpv6")
            )
            && matches!(
                p["field"].as_str(),
                Some("saddr" | "daddr" | "sport" | "dport" | "type")
            );
    }
    false
}

fn literal(value: &Value, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    match value {
        Value::String(s) => s.len() < 256 && !s.contains(['\n', '\r', '\0']),
        Value::Number(n) => n.as_u64().is_some(),
        Value::Array(a) => a.len() <= 256 && a.iter().all(|v| literal(v, depth + 1)),
        Value::Object(_) if object(value, &["set"]) => literal(&value["set"], depth + 1),
        Value::Object(_) if object(value, &["prefix"]) => {
            let p = &value["prefix"];
            object(p, &["addr", "len"])
                && p["addr"]
                    .as_str()
                    .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
                && p["len"].as_u64().is_some_and(|n| n <= 128)
        }
        _ => false,
    }
}

pub fn rule(text: &str, known_chains: &[&str]) -> Result<String> {
    if text.len() > 8192 {
        return Err(Error::Limit);
    }
    let value = crate::strict_json::parse(text)?;
    let expressions = value.as_array().ok_or(Error::Firewall)?;
    if expressions.is_empty() || expressions.len() > 32 {
        return Err(Error::Firewall);
    }
    let mut normalized = Vec::new();
    let mut verdict = false;
    for expr in expressions {
        if verdict {
            return Err(Error::Firewall);
        }
        let o = expr
            .as_object()
            .filter(|o| o.len() == 1)
            .ok_or(Error::Firewall)?;
        let (kind, body) = o.iter().next().ok_or(Error::Firewall)?;
        match kind.as_str() {
            "accept" | "drop" | "return" if body.is_null() => verdict = true,
            "reject"
                if object(body, &["type", "expr"])
                    && body["type"] == "icmpx"
                    && body["expr"] == "admin-prohibited" =>
            {
                verdict = true
            }
            "jump" | "goto"
                if object(body, &["target"])
                    && body["target"]
                        .as_str()
                        .is_some_and(|s| known_chains.contains(&s)) =>
            {
                verdict = true
            }
            "match"
                if object(body, &["op", "left", "right"])
                    && matches!(body["op"].as_str(), Some("==" | "!=" | "in"))
                    && operand(&body["left"])
                    && literal(&body["right"], 0) => {}
            "counter"
                if object(body, &["packets", "bytes"])
                    && body["packets"].as_u64().is_some()
                    && body["bytes"].as_u64().is_some() =>
            {
                continue
            }
            _ => return Err(Error::Firewall),
        }
        normalized.push(expr.clone());
    }
    if !verdict {
        return Err(Error::Firewall);
    }
    serde_json::to_string(&normalized).map_err(|_| Error::Format)
}
