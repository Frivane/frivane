//! Метаданные безопасного канала; spans и произвольная строка не печатаются.
use serde_json::{json, Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn stamp(fields: &mut Map<String, Value>) {
    fields.insert("target".into(), json!("aegis::explain"));
    fields.insert("event_code".into(), json!("explain_decision"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    fields.insert("ts_unix_ms".into(), json!(now.as_millis() as u64));
}

/// Ранние локальные команды обходят обычный запуск клиента и JSONL sink.
pub fn init_explain_only() {
    if aegis_explain::enabled() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("aegis::explain=info")
            .event_format(super::PrivateEventFormat)
            .with_writer(std::io::stderr)
            .try_init();
    }
}
