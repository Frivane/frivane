//! Fonts and text sizes for one monitor's scale.
use super::sys::wide;
use std::ptr;
use windows_sys::Win32::Foundation::{HWND, RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DrawTextW, GetDC, GetTextExtentPoint32W, GetTextMetricsW, ReleaseDC,
    SelectObject, DT_CALCRECT, DT_NOPREFIX, DT_WORDBREAK, HDC, HFONT, HGDIOBJ, TEXTMETRICW,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, SystemParametersInfoForDpi};
use windows_sys::Win32::UI::WindowsAndMessaging::{NONCLIENTMETRICSW, SPI_GETNONCLIENTMETRICS};

pub(super) fn dpi(hwnd: HWND) -> i32 {
    // SAFETY: any window handle; zero means the handle is not a window.
    match unsafe { GetDpiForWindow(hwnd) } {
        0 => 96,
        dpi => dpi as i32,
    }
}

/// The message font of Windows at `dpi`. The caller deletes it.
pub(super) fn message_font(dpi: i32) -> HFONT {
    // SAFETY: a zeroed NONCLIENTMETRICSW with its size set is the documented
    // input.
    unsafe {
        let mut metrics: NONCLIENTMETRICSW = std::mem::zeroed();
        let size = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        metrics.cbSize = size;
        let target = (&mut metrics as *mut NONCLIENTMETRICSW).cast();
        if SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, size, target, 0, dpi as u32) == 0 {
            return ptr::null_mut();
        }
        CreateFontIndirectW(&metrics.lfMessageFont)
    }
}

/// Text sizes in one window with one font.
pub(super) struct Ruler {
    hwnd: HWND,
    dc: HDC,
    previous: HGDIOBJ,
}

impl Ruler {
    pub(super) fn new(hwnd: HWND, font: HFONT) -> Self {
        // SAFETY: released and restored in `drop`.
        unsafe {
            let dc = GetDC(hwnd);
            let previous = SelectObject(dc, font);
            Self { hwnd, dc, previous }
        }
    }

    pub(super) fn line(&self) -> i32 {
        // SAFETY: our DC and a writable structure.
        let mut metrics: TEXTMETRICW = unsafe { std::mem::zeroed() };
        unsafe {
            GetTextMetricsW(self.dc, &mut metrics);
        }
        metrics.tmHeight.max(12)
    }

    pub(super) fn width(&self, text: &str) -> i32 {
        let text = wide(text);
        let mut size = SIZE { cx: 0, cy: 0 };
        // SAFETY: our DC; the length excludes the closing NUL.
        unsafe {
            GetTextExtentPoint32W(self.dc, text.as_ptr(), text.len() as i32 - 1, &mut size);
        }
        size.cx
    }

    /// Height of `text` wrapped to `width`, as a STATIC control draws it.
    pub(super) fn wrapped(&self, text: &str, width: i32) -> i32 {
        let text = wide(text);
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: 0,
        };
        // SAFETY: our DC; DT_CALCRECT only writes `rect`.
        unsafe {
            DrawTextW(
                self.dc,
                text.as_ptr(),
                text.len() as i32 - 1,
                &mut rect,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
        }
        rect.bottom
    }
}

impl Drop for Ruler {
    fn drop(&mut self) {
        // SAFETY: the DC and the object taken in `new`.
        unsafe {
            SelectObject(self.dc, self.previous);
            ReleaseDC(self.hwnd, self.dc);
        }
    }
}
