#[path = "connection_routes.rs"]
mod routes;
use super::*;
use aegis_client::connection::{
    view,
    wire::{local, Check, Refusal, Report, ResultRow, Status},
};
use aegis_network_extension::provider_xpc::{query_provider, Reply, Verb};
use std::sync::atomic::{AtomicBool, Ordering};

static STATUS: Mutex<Option<Status>> = Mutex::new(None);
static LAST: Mutex<Option<Report>> = Mutex::new(None);
static READING: AtomicBool = AtomicBool::new(false);
static RUNNING: AtomicBool = AtomicBool::new(false);

fn language() -> &'static str {
    match menu_l10n::lang() {
        menu_l10n::Lang::En => "en",
        menu_l10n::Lang::Es => "es",
        menu_l10n::Lang::Ru => "ru",
    }
}

fn read(request: bool) -> Option<(Status, Option<Report>)> {
    let value = match query_provider(if request {
        Verb::RequestCheck
    } else {
        Verb::Connection
    })
    .ok()?
    {
        Reply::Connection(v) | Reply::RequestCheck(v) => v,
        _ => return None,
    };
    Some((
        serde_json::from_value(value["connection_status_v1"].clone()).ok()?,
        serde_json::from_value(value["result"].clone()).ok()?,
    ))
}

pub(super) fn refresh() {
    if READING.swap(true, Ordering::AcqRel) {
        return;
    }
    std::thread::spawn(|| {
        let next = read(false).map(|p| p.0);
        *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = next;
        READING.store(false, Ordering::Release);
        on_main(|mtm| {
            UI.with(|ui| {
                let Ok(mut ui) = ui.try_borrow_mut() else {
                    return;
                };
                if let Some(ui) = ui.as_mut() {
                    ui.shown = None;
                }
            });
            render(mtm);
        });
    });
}

fn checks() -> Report {
    let mut refusal = Refusal::Timeout;
    for i in 0..=22 {
        match read(i == 0) {
            Some((_, Some(report))) => return report,
            Some((s, None)) if s.running => std::thread::sleep(Duration::from_millis(500)),
            _ => {
                refusal = Refusal::ServiceUnavailable;
                break;
            }
        }
    }
    let mut rows = aegis_client::connection::diagnostics::unavailable_routes();
    rows.push(ResultRow {
        check: Check::Service,
        transport: None,
        refusal_site: Some(refusal),
    });
    Report {
        diagnostics_v1: rows,
        server_ipv6: None,
    }
}

pub(super) fn run() {
    if RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    std::thread::spawn(|| {
        let mut report = checks();
        routes::apply(&mut report);
        let text = view::results(&report, language());
        *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(report);
        RUNNING.store(false, Ordering::Release);
        on_main(move |mtm| show_when_free(mtm, move |mtm| notify(mtm, false, "Frivane", &text)));
    });
}

pub(super) fn append(mut text: String) -> String {
    if let Some(r) = LAST.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        text.push('\n');
        text.push_str(&serde_json::json!(r).to_string());
    }
    text
}

pub(super) fn draw(mtm: MainThreadMarker, ui: &Ui) {
    let lang = language();
    let label = local(lang, "View details", "Подробнее", "Ver detalles");
    let item = NSMenuItem::initWithTitle_action_keyEquivalent(
        NSMenuItem::alloc(mtm),
        &NSString::from_str(label),
        None,
        &NSString::from_str(""),
    );
    let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str(label));
    if let Some(status) = STATUS.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        for line in view::details(status, lang, 50).lines() {
            info_item(mtm, &menu, line);
        }
    } else {
        info_item(
            mtm,
            &menu,
            local(
                lang,
                "Service unavailable",
                "Служба недоступна",
                "Servicio no disponible",
            ),
        );
    }
    item.setSubmenu(Some(&menu));
    ui.menu.addItem(&item);
    action_item(
        mtm,
        &ui.menu,
        &ui.controller,
        local(
            lang,
            "Run diagnostics",
            "Запустить диагностику",
            "Ejecutar diagnóstico",
        ),
        sel!(runChecks:),
        !RUNNING.load(Ordering::Acquire),
        "",
    );
}
