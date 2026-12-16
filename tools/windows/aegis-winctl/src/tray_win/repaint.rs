//! Drawing a window anew after its controls moved or the scale changed.
use std::ptr;

use windows_sys::Win32::Foundation::{HWND, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    RedrawWindow, RDW_ALLCHILDREN, RDW_ERASE, RDW_FRAME, RDW_INVALIDATE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    KillTimer, SetTimer, WM_DPICHANGED, WM_THEMECHANGED, WM_TIMER,
};

const SETTLED: usize = 0x4652;
/// Windows prepares the look of a scale it has not shown yet after it has told
/// the window about it. Fields drawn before that stay without their borders.
const SETTLE_MS: u32 = 500;

/// Controls change places: what one left behind must not stay under another.
pub(super) fn now(hwnd: HWND) {
    // SAFETY: our window.
    unsafe {
        RedrawWindow(
            hwnd,
            ptr::null(),
            ptr::null_mut(),
            RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
        );
    }
}

/// Called first by the window procedures. A new scale or theme is drawn once
/// more when it has settled; `true` means that the message needs nothing else.
pub(super) fn message(hwnd: HWND, message: u32, wparam: WPARAM) -> bool {
    match message {
        WM_DPICHANGED | WM_THEMECHANGED => {
            // SAFETY: our window; the same timer starts over.
            unsafe { SetTimer(hwnd, SETTLED, SETTLE_MS, None) };
            false
        }
        WM_TIMER if wparam == SETTLED => {
            // SAFETY: our window and its timer.
            unsafe { KillTimer(hwnd, SETTLED) };
            now(hwnd);
            true
        }
        _ => false,
    }
}
