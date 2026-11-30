//! Optional owner annotations and exact-ID selection, separate from secrets.
use super::*;

pub(super) struct Fields {
    id: HWND,
    name: HWND,
    labels: [HWND; 2],
}

impl Fields {
    pub(super) fn new(parent: HWND) -> Self {
        let id = edit(parent, 314, MARGIN, 346, INNER, 0);
        let name = edit(parent, 315, MARGIN, 398, INNER, 0);
        let labels = [
            label(
                parent,
                tr(
                    "Exact device ID (from Devices)",
                    "Точный ID устройства (из списка)",
                ),
                MARGIN,
                326,
                INNER,
            ),
            label(
                parent,
                tr(
                    "Device name (invitation or rename)",
                    "Имя устройства (приглашение или переименование)",
                ),
                MARGIN,
                378,
                INNER,
            ),
        ];
        Self { id, name, labels }
    }
    pub(super) fn show(&self, visible: bool) {
        for hwnd in [self.id, self.name].into_iter().chain(self.labels) {
            show(hwnd, visible);
            enable(hwnd, visible);
        }
    }
    pub(super) fn values(&self) -> (String, String) {
        (text_of(self.id), text_of(self.name))
    }
}

pub(super) fn show_result(parent: HWND, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ES_AUTOVSCROLL, ES_MULTILINE, WS_OVERLAPPEDWINDOW, WS_VSCROLL,
    };
    let class = wide("STATIC");
    let title = wide(tr("Owner status", "Статус владельца"));
    unsafe {
        let window = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class.as_ptr(),
            title.as_ptr(),
            (WS_OVERLAPPEDWINDOW & !windows_sys::Win32::UI::WindowsAndMessaging::WS_THICKFRAME)
                | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            640,
            500,
            parent,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        );
        if window.is_null() {
            return;
        }
        let output = create(
            window,
            "EDIT",
            "",
            WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32,
            WS_EX_CLIENTEDGE,
            (8, 8, 604, 440),
            0,
        );
        SendMessageW(
            output,
            windows_sys::Win32::UI::Controls::EM_SETLIMITTEXT,
            2 * 1024 * 1024,
            0,
        );
        set_text(output, &text.replace('\n', "\r\n"));
        SetForegroundWindow(window);
    }
}
