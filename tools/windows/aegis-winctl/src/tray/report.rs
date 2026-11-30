//! «Поделиться журналом»: one JSON object of codes and numbers for the
//! person who helps. It never holds an address, a host name, a path, a user
//! name, a fingerprint, a device id, a key or an invitation: only the fields
//! built here, each from a closed set of codes or a number.

use serde_json::{json, Value};

use super::status::{ServiceSnapshot, View};

pub(crate) const SCHEMA: &str = "aegis_windows_tray_report_v1";
/// How many past actions the report keeps.
pub(crate) const HISTORY: usize = 20;

/// One past action: when, what, how it ended (codes only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) at_unix: u64,
    pub(crate) action: &'static str,
    pub(crate) result: String,
}

/// A bounded history of codes; older events fall off.
#[derive(Clone, Debug, Default)]
pub(crate) struct History {
    events: std::collections::VecDeque<Event>,
}

impl History {
    pub(crate) fn push(&mut self, at_unix: u64, action: &'static str, result: impl Into<String>) {
        let result = result.into();
        // A result is a code: lowercase letters, digits and '_' only.
        let result = if !result.is_empty()
            && result.len() <= 48
            && result
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            result
        } else {
            "unknown".into()
        };
        self.events.push_back(Event {
            at_unix,
            action,
            result,
        });
        while self.events.len() > HISTORY {
            self.events.pop_front();
        }
    }

    #[cfg(test)]
    pub(crate) fn last(&self) -> Option<&Event> {
        self.events.back()
    }
}

/// Everything the report may say.
#[derive(Clone, Debug)]
pub(crate) struct Input<'a> {
    pub(crate) app_version: &'static str,
    /// Windows version numbers (major, minor, build).
    pub(crate) windows: Option<(u32, u32, u32)>,
    pub(crate) lang: &'static str,
    pub(crate) view: View,
    pub(crate) service: Option<ServiceSnapshot>,
    /// Persistent AEGIS block filters, when Windows let the app count them.
    pub(crate) persistent_blocks: Option<usize>,
    pub(crate) elevated: bool,
    pub(crate) autostart: bool,
    pub(crate) root_known: bool,
    pub(crate) winctl_present: bool,
    pub(crate) client_present: bool,
    pub(crate) server_packages: usize,
    pub(crate) history: &'a History,
    pub(crate) generated_unix: u64,
}

pub(crate) fn build(input: &Input<'_>) -> Value {
    let service = input.service.map(|service| {
        json!({
            "exists": service.exists,
            "state_code": service.state_code,
            "win32_exit_code": service.win32_exit_code,
            "service_exit_code": service.service_exit_code,
        })
    });
    let history: Vec<Value> = input
        .history
        .events
        .iter()
        .map(|event| json!({"at": event.at_unix, "action": event.action, "result": event.result}))
        .collect();
    json!({
        "schema": SCHEMA,
        "generated": input.generated_unix,
        "app_version": input.app_version,
        "windows": input.windows.map(|(major, minor, build)| json!([major, minor, build])),
        "lang": input.lang,
        "status": input.view.code(),
        "service": service,
        "persistent_blocks": input.persistent_blocks,
        "elevated": input.elevated,
        "autostart": input.autostart,
        "installation_found": input.root_known,
        "winctl_present": input.winctl_present,
        "client_present": input.client_present,
        "server_packages": input.server_packages,
        "relay_health": "not_probed",
        "history": history,
    })
}

/// The pretty JSON put on the clipboard.
pub(crate) fn render(input: &Input<'_>) -> String {
    serde_json::to_string_pretty(&build(input)).unwrap_or_else(|_| "{}".into())
}
