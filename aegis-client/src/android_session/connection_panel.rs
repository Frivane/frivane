use super::{load_settings_gated, lock, Path, LOG};
use crate::connection::{
    view,
    wire::{Check, Refusal, Report, ResultRow},
};
use std::sync::Mutex;

static LAST: Mutex<Option<Report>> = Mutex::new(None);

// Invoked from the shell's IO dispatcher, never from a session runtime.
pub fn run_checks(root: &Path, lang: &str, link: &[u8]) -> String {
    let settings = load_settings_gated(root).ok();
    let mut report = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(crate::relay::diagnose::run(settings.as_ref())),
        Err(_) => Report {
            diagnostics_v1: vec![ResultRow {
                check: Check::Service,
                transport: None,
                refusal_site: Some(Refusal::ServiceUnavailable),
            }],
            server_ipv6: None,
        },
    };
    crate::connection::android_routes::apply(&mut report, link);
    let text = view::results(&report, lang);
    *lock(&LAST) = Some(report);
    text
}

pub fn diagnostics(root: &Path) -> String {
    let mut lines = vec![crate::android_screen::share_status(&super::status(root))];
    lines.extend(lock(&LOG).iter().cloned());
    if let Some(report) = lock(&LAST).as_ref() {
        lines.push(serde_json::json!(report).to_string());
    }
    lines.join("\n")
}
