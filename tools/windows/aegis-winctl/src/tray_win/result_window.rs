//! The answer of an owner action in a window of its own: read-only text that
//! can be scrolled and copied by the person. One window, reused.
use super::dialog::{accept_dpi, delete_font};
use super::sys::{self, wide};
use super::{measure, repaint, viewport};
use crate::tray::icon::Tint;
use crate::tray::l10n::tr;
use crate::tray::layout::{scaled, within};
use std::cell::Cell;
use std::ptr;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::HFONT;
use windows_sys::Win32::UI::Controls::{EM_SETLIMITTEXT, EM_SETSEL};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, SetFocus, VK_CONTROL, VK_ESCAPE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

pub(super) const CLASS: &str = "AEGIS.Result";

#[derive(Clone, Copy)]
struct Open {
    window: HWND,
    text: HWND,
    font: HFONT,
    icons: [HICON; 2],
}

thread_local! { static OPEN: Cell<Option<Open>> = const { Cell::new(None) }; }

pub(super) fn show(text: &str) {
    super::connection::stop();
    present(tr("Server answer", "Ответ сервера"), text, true);
}

pub(super) fn present(title: &str, text: &str, activate: bool) {
    let title = wide(&format!("Frivane — {title}"));
    let Some(open) = OPEN.with(Cell::get).or_else(create) else {
        return;
    };
    let text = wide(&text.replace("\r\n", "\n").replace('\n', "\r\n"));
    // SAFETY: our window and control; NUL-terminated text.
    unsafe {
        SetWindowTextW(open.text, text.as_ptr());
        SetWindowTextW(open.window, title.as_ptr());
        if !activate {
            return;
        }
        ShowWindow(open.window, SW_SHOWNORMAL);
        SetForegroundWindow(open.window);
        SetFocus(open.text);
    }
}

fn create() -> Option<Open> {
    let class = wide(CLASS);
    let title = wide(&format!(
        "Frivane — {}",
        tr("Server answer", "Ответ сервера")
    ));
    let edit = wide("EDIT");
    // SAFETY: the class is registered by `tray_win::run`; a child edit
    // control of the new window.
    let (window, text) = unsafe {
        let window = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            640,
            440,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        );
        if window.is_null() {
            return None;
        }
        let text = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            edit.as_ptr(),
            ptr::null(),
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | WS_VSCROLL
                | (ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32,
            0,
            0,
            0,
            0,
            window,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        );
        SendMessageW(text, EM_SETLIMITTEXT, 2 * 1024 * 1024, 0);
        (window, text)
    };
    let dpi = measure::dpi(window);
    let open = Open {
        window,
        text,
        font: measure::message_font(dpi),
        icons: [
            sys::make_icon(Tint::Normal, sys::small_icon(dpi)),
            sys::make_icon(Tint::Normal, sys::large_icon(dpi)),
        ],
    };
    OPEN.with(|cell| cell.set(Some(open)));
    // SAFETY: our windows, font and icons.
    unsafe {
        SendMessageW(text, WM_SETFONT, open.font as usize, 1);
        SendMessageW(
            window,
            WM_SETICON,
            ICON_SMALL as usize,
            open.icons[0] as isize,
        );
        SendMessageW(
            window,
            WM_SETICON,
            ICON_BIG as usize,
            open.icons[1] as isize,
        );
        if let Some(work) = viewport::work_area(window) {
            let (width, height) = (scaled(640, dpi), scaled(440, dpi));
            let corner = (
                (work.0 + work.2 - width) / 2,
                (work.1 + work.3 - height) / 2,
            );
            let (x, y, width, height) = within(work, (corner.0, corner.1, width, height));
            SetWindowPos(
                window,
                ptr::null_mut(),
                x,
                y,
                width,
                height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
    arrange(open);
    Some(open)
}

fn arrange(open: Open) {
    let margin = scaled(12, measure::dpi(open.window));
    let mut rect: RECT = unsafe { std::mem::zeroed() };
    // SAFETY: our window and its control.
    unsafe {
        GetClientRect(open.window, &mut rect);
        MoveWindow(
            open.text,
            margin,
            margin,
            (rect.right - 2 * margin).max(0),
            (rect.bottom - 2 * margin).max(0),
            1,
        );
    }
}

/// Escape closes the window, Ctrl+A selects its text.
pub(super) fn message(message: &MSG) -> bool {
    let Some(open) = OPEN.with(Cell::get) else {
        return false;
    };
    if message.message != WM_KEYDOWN || message.hwnd != open.text && message.hwnd != open.window {
        return false;
    }
    // SAFETY: our windows.
    unsafe {
        if message.wParam == usize::from(VK_ESCAPE) {
            DestroyWindow(open.window);
            return true;
        }
        if message.wParam == usize::from(b'A') && GetKeyState(i32::from(VK_CONTROL)) < 0 {
            SendMessageW(open.text, EM_SETSEL, 0, -1);
            return true;
        }
    }
    false
}

pub(super) unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if repaint::message(hwnd, message, wparam) {
        return 0;
    }
    let open = OPEN.with(Cell::get).filter(|open| open.window == hwnd);
    match (message, open) {
        (WM_SIZE, Some(open)) => arrange(open),
        (WM_SETFOCUS, Some(open)) => {
            // SAFETY: our control.
            unsafe { SetFocus(open.text) };
        }
        (WM_DPICHANGED, Some(open)) => {
            let font = measure::message_font(measure::dpi(hwnd));
            OPEN.with(|cell| cell.set(Some(Open { font, ..open })));
            // SAFETY: our control; this message's `lparam`.
            unsafe {
                SendMessageW(open.text, WM_SETFONT, font as usize, 1);
                accept_dpi(hwnd, lparam);
            }
            delete_font(open.font);
        }
        (WM_DESTROY, Some(open)) => {
            super::connection::stop();
            OPEN.with(|cell| cell.set(None));
            delete_font(open.font);
            open.icons.into_iter().for_each(sys::destroy_icon);
        }
        // SAFETY: default handling.
        _ => return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
    0
}
