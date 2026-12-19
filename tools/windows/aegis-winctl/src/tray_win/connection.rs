use super::*;
use std::os::windows::io::AsRawHandle;
use tokio::{io::AsyncReadExt, net::windows::named_pipe::ClientOptions};
use windows_sys::Win32::{
    System::Pipes::GetNamedPipeServerProcessId, UI::WindowsAndMessaging::HMENU,
};

#[path = "../../../../../aegis-client/src/connection/view.rs"]
mod view;
#[path = "../../../../../aegis-client/src/connection/wire.rs"]
mod wire;

const DETAILS: u16 = 60001;
const RUN: u16 = 60002;
thread_local! {
    static LIVE: Cell<bool> = const { Cell::new(false) };
    static BUSY: Cell<bool> = const { Cell::new(false) };
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    static LAST: RefCell<Option<wire::Report>> = const { RefCell::new(None) };
}

fn language() -> &'static str {
    l10n::code(l10n::lang())
}

pub(super) fn items(popup: HMENU) {
    for (id, label) in [
        (
            DETAILS,
            wire::local(language(), "View details", "Подробнее", "Ver detalles"),
        ),
        (
            RUN,
            wire::local(
                language(),
                "Run diagnostics",
                "Запустить диагностику",
                "Ejecutar diagnóstico",
            ),
        ),
    ] {
        // SAFETY: the popup belongs to this UI thread and copies the string.
        unsafe {
            let disabled = id == RUN && RUNNING.with(Cell::get);
            let flags = MF_STRING | if disabled { MF_GRAYED } else { 0 };
            AppendMenuW(popup, flags, usize::from(id), wide(label).as_ptr());
        }
    }
}

pub(super) struct Response {
    checks: bool,
    activate: bool,
    pid: u32,
    bytes: Option<Vec<u8>>,
}

fn pid() -> u32 {
    with_app(|app| match app.probe {
        Probe::Service(s) => s.pid,
        _ => 0,
    })
    .unwrap_or(0)
}

async fn read(pid: u32, checks: bool) -> Option<Vec<u8>> {
    if pid == 0 {
        return None;
    }
    let kind = if checks { "diagnostics" } else { "status" };
    let mut pipe = ClientOptions::new()
        .write(false)
        .security_qos_flags(0)
        .open(format!(r"\\.\pipe\Frivane.{pid}.{kind}.v1"))
        .ok()?;
    let mut server = 0;
    // SAFETY: the pipe stays open through the query.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
        || server != pid
    {
        return None;
    }
    let size = pipe.read_u32().await.ok()? as usize;
    if size > 16384 {
        return None;
    }
    let mut bytes = vec![0; size];
    pipe.read_exact(&mut bytes).await.ok()?;
    Some(bytes)
}

fn request(checks: bool, activate: bool) {
    let busy = if checks { &RUNNING } else { &BUSY };
    if busy.with(|b| b.replace(true)) {
        return;
    }
    let pid = pid();
    let Some((hwnd, done)) = with_app(|app| (app.hwnd as isize, app.done.clone())) else {
        return;
    };
    std::thread::spawn(move || {
        let bytes = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
            .and_then(|rt| {
                rt.block_on(async {
                    tokio::time::timeout(
                        std::time::Duration::from_secs(if checks { 24 } else { 2 }),
                        read(pid, checks),
                    )
                    .await
                    .ok()
                    .flatten()
                })
            });
        if let Ok(mut queue) = done.lock() {
            queue.push_back(Done::Connection(Response {
                checks,
                activate,
                pid,
                bytes,
            }));
        }
        post_wake(hwnd);
    });
}

pub(super) fn select(id: u16) -> bool {
    if !matches!(id, DETAILS | RUN) {
        return false;
    }
    LIVE.with(|v| v.set(true));
    if id == RUN {
        LAST.with(|v| *v.borrow_mut() = None);
        request(true, false);
    }
    request(false, true);
    true
}

pub(super) fn tick() {
    if LIVE.with(Cell::get) {
        request(false, false);
    }
}
pub(super) fn stop() {
    LIVE.with(|v| v.set(false));
}

pub(super) fn display(r: Response) {
    let busy = if r.checks { &RUNNING } else { &BUSY };
    busy.with(|b| b.set(false));
    let bytes = r.bytes.filter(|_| pid() == r.pid).unwrap_or_default();
    if r.checks {
        let report = serde_json::from_slice(&bytes).unwrap_or_else(|_| wire::Report {
            diagnostics_v1: vec![wire::ResultRow {
                check: wire::Check::Service,
                transport: None,
                refusal_site: Some(wire::Refusal::ServiceUnavailable),
            }],
            server_ipv6: None,
        });
        LAST.with(|v| *v.borrow_mut() = Some(report));
        tick();
        return;
    }
    if !LIVE.with(Cell::get) {
        return;
    }
    let lang = language();
    let mut text = serde_json::from_slice::<wire::Status>(&bytes)
        .ok()
        .filter(wire::Status::valid_feed)
        .map(|s| view::details(&s, lang, 50))
        .unwrap_or_else(|| {
            wire::local(
                lang,
                "Service unavailable",
                "Служба недоступна",
                "Servicio no disponible",
            )
            .into()
        });
    if RUNNING.with(Cell::get) {
        text.push_str(wire::local(
            lang,
            "

Checking…",
            "

Проверка…",
            "

Comprobando…",
        ));
    }
    LAST.with(|v| {
        if let Some(report) = v.borrow().as_ref() {
            text.push_str("\n\n");
            text.push_str(&view::results(report, lang));
        }
    });
    result_window::present(
        wire::local(lang, "Connection", "Соединение", "Conexión"),
        &text,
        r.activate,
    );
}

pub(super) fn append(mut text: String) -> String {
    LAST.with(|v| {
        if let Some(report) = v.borrow().as_ref() {
            text.push_str("\r\n");
            text.push_str(&serde_json::json!(report).to_string());
        }
    });
    text
}
