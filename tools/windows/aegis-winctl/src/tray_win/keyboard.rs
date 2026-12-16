//! Explicit Enter/Escape handling; host trust is never the default action.
use super::dialog;
use super::{deliver, viewport, Input};
use crate::tray::screen::{Button, View};
use std::cell::Cell;
use windows_sys::Win32::Foundation::{HWND, WPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetActiveWindow, GetFocus, IsWindowEnabled, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

thread_local! {
    static DEFAULT: Cell<Option<Button>> = const { Cell::new(None) };
    /// Where this step starts, for a window that comes back after it changed.
    static PREFERRED: Cell<HWND> = const { Cell::new(std::ptr::null_mut()) };
    /// The control that had the focus when the window was left.
    static LEFT: Cell<HWND> = const { Cell::new(std::ptr::null_mut()) };
}

pub(super) fn update(view: &View) {
    DEFAULT.with(|cell| cell.set(view.default_button()));
}

pub(super) fn message(hwnd: HWND, message: &MSG) -> bool {
    if message.message != WM_KEYDOWN {
        return false;
    }
    let focus = unsafe { GetFocus() };
    if focus != hwnd && unsafe { IsChild(hwnd, focus) } == 0 {
        return false;
    }
    match message.wParam as u16 {
        VK_ESCAPE => {
            deliver(Input::DialogClose);
            true
        }
        VK_RETURN => {
            let id = u16::try_from(unsafe { GetDlgCtrlID(focus) }).unwrap_or(0);
            match id {
                dialog::ID_KEY_BROWSE => deliver(Input::Dialog(id)),
                // The device fields serve several buttons: Enter there must
                // not start an install.
                dialog::ID_DEVICE_ID | dialog::ID_DEVICE_NAME => {}
                _ => {
                    if let Some(button) = Button::from_id(id).or_else(|| DEFAULT.with(Cell::get)) {
                        deliver(Input::Dialog(button.id()));
                    }
                }
            }
            true
        }
        _ => false,
    }
}

/// Coming back to the window goes on at the control it was left at.
pub(super) fn activation(hwnd: HWND, message: u32, wparam: WPARAM) -> bool {
    // SAFETY: handles of this thread's windows.
    unsafe {
        if message == WM_ACTIVATE && wparam & 0xffff == 0 {
            let focus = GetFocus();
            if IsChild(hwnd, focus) != 0 {
                LEFT.with(|cell| cell.set(focus));
            }
            return false;
        }
        if message != WM_SETFOCUS {
            return false;
        }
        let usable = |control: &HWND| IsChild(hwnd, *control) != 0 && takes_keys(*control);
        let target = [LEFT.with(Cell::get), PREFERRED.with(Cell::get)]
            .into_iter()
            .find(usable);
        target.is_some_and(|control| {
            SetFocus(control);
            true
        })
    }
}

fn takes_keys(control: HWND) -> bool {
    // SAFETY: a handle of this thread's window, or null.
    unsafe { IsWindowEnabled(control) != 0 && IsWindowVisible(control) != 0 }
}

/// When the focused control is gone, go on at `preferred`. Windows takes the
/// focus away altogether from a control that is switched off, so "no focus
/// in the active window" counts too: without it Enter and Escape are lost.
pub(super) fn restore_focus(hwnd: HWND, preferred: HWND) {
    // SAFETY: handles of this thread's windows.
    unsafe {
        PREFERRED.with(|cell| cell.set(preferred));
        let focus = GetFocus();
        let lost = focus == hwnd
            || focus.is_null() && GetActiveWindow() == hwnd
            || IsChild(hwnd, focus) != 0 && !takes_keys(focus);
        if lost && IsWindowVisible(hwnd) != 0 {
            SetFocus(if preferred.is_null() { hwnd } else { preferred });
        }
    }
    viewport::focus_visible(hwnd);
}

/// Runs on Windows only, with real windows of this thread.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray_win::sys::wide;
    use std::ptr;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;

    unsafe fn window(class: &str, style: u32, parent: HWND) -> HWND {
        let class = wide(class);
        CreateWindowExW(
            0,
            class.as_ptr(),
            ptr::null(),
            style | WS_VISIBLE,
            0,
            0,
            200,
            100,
            parent,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        )
    }

    #[test]
    fn a_step_that_switches_the_pressed_button_off_keeps_the_keyboard() {
        // SAFETY: windows this test makes and destroys on its own thread.
        unsafe {
            let parent = window("STATIC", WS_OVERLAPPEDWINDOW, ptr::null_mut());
            let pressed = window("BUTTON", WS_CHILD | WS_TABSTOP, parent);
            let cancel = window("BUTTON", WS_CHILD | WS_TABSTOP, parent);
            assert!(!parent.is_null() && !pressed.is_null() && !cancel.is_null());
            SetFocus(pressed);
            assert_eq!(GetFocus(), pressed);
            EnableWindow(pressed, 0);
            ShowWindow(pressed, SW_HIDE);
            restore_focus(parent, ptr::null_mut());
            assert_eq!(GetFocus(), parent, "a step without buttons");
            restore_focus(parent, cancel);
            assert_eq!(GetFocus(), cancel, "the question that follows");
            restore_focus(parent, pressed);
            assert_eq!(GetFocus(), cancel, "a usable focus is not moved");
            DestroyWindow(parent);
        }
    }
}
