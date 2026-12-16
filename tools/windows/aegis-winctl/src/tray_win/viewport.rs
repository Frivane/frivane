//! The own-server window's size and scrolling: as tall as its contents, at
//! most the work area of its monitor; the rest is reached by scrolling.
use crate::tray::layout::{self, Plan};
use std::cell::Cell;
use std::ptr;
use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, InvalidateRect, MonitorFromWindow, ScreenToClient, MONITORINFO,
    MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::UI::Controls::SetScrollInfo;
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

thread_local! {
    static OFFSET: Cell<i32> = const { Cell::new(0) };
    static CONTENT: Cell<i32> = const { Cell::new(0) };
}

/// The work area `(left, top, right, bottom)` of the window's monitor.
pub(super) fn work_area(hwnd: HWND) -> Option<(i32, i32, i32, i32)> {
    let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
    // SAFETY: any window has a nearest monitor; `info` has its size set.
    let known =
        unsafe { GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut info) }
            != 0;
    let work = info.rcWork;
    known.then_some((work.left, work.top, work.right, work.bottom))
}

/// Size the window for `plan`. A new window is centred, an open one keeps its
/// corner unless it would leave the work area.
pub(super) fn fit(hwnd: HWND, dpi: i32, plan: &Plan, centre: bool) {
    let Some(work) = work_area(hwnd) else {
        return;
    };
    // SAFETY: our window; RECTs are plain outputs.
    unsafe {
        if IsIconic(hwnd) != 0 {
            return;
        }
        let mut outer = RECT {
            left: 0,
            top: 0,
            right: layout::scaled(layout::CLIENT_WIDTH, dpi),
            bottom: plan.height,
        };
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32 & !WS_VSCROLL;
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
        AdjustWindowRectExForDpi(&mut outer, style, 0, ex_style, dpi as u32);
        let mut width = outer.right - outer.left;
        let height = outer.bottom - outer.top;
        if height > work.3 - work.1 {
            width += GetSystemMetricsForDpi(SM_CXVSCROLL, dpi as u32);
        }
        let mut now: RECT = std::mem::zeroed();
        GetWindowRect(hwnd, &mut now);
        let corner = if centre {
            (
                work.0 + (work.2 - work.0 - width) / 2,
                work.1 + (work.3 - work.1 - height) / 2,
            )
        } else {
            (now.left, now.top)
        };
        let (x, y, width, height) = layout::within(work, (corner.0, corner.1, width, height));
        if (x, y, x + width, y + height) != (now.left, now.top, now.right, now.bottom) {
            SetWindowPos(
                hwnd,
                ptr::null_mut(),
                x,
                y,
                width,
                height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
}

fn page(hwnd: HWND) -> i32 {
    let mut rect: RECT = unsafe { std::mem::zeroed() };
    // SAFETY: our window and a writable RECT.
    unsafe {
        GetClientRect(hwnd, &mut rect);
    }
    rect.bottom.max(1)
}

fn set_bar(hwnd: HWND, page: i32, position: i32) {
    let info = SCROLLINFO {
        cbSize: std::mem::size_of::<SCROLLINFO>() as u32,
        fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
        nMin: 0,
        nMax: CONTENT.with(Cell::get) - 1,
        nPage: page as u32,
        nPos: position,
        nTrackPos: 0,
    };
    // SAFETY: our window and a filled SCROLLINFO.
    unsafe {
        SetScrollInfo(hwnd, SB_VERT, &info, 1);
    }
}

fn clamp(requested: i32, page: i32) -> i32 {
    requested.clamp(0, (CONTENT.with(Cell::get) - page).max(0))
}

/// New contents of `height`: the scroll offset the controls are placed with.
pub(super) fn contents(hwnd: HWND, height: i32) -> i32 {
    CONTENT.with(|cell| cell.set(height));
    let page = page(hwnd);
    let position = clamp(OFFSET.with(Cell::get), page);
    OFFSET.with(|cell| cell.set(position));
    set_bar(hwnd, page, position);
    position
}

/// Forget the scroll position of a window that is gone.
pub(super) fn reset() {
    OFFSET.with(|cell| cell.set(0));
    CONTENT.with(|cell| cell.set(0));
}

fn scroll(hwnd: HWND, requested: i32) {
    let page = page(hwnd);
    let position = clamp(requested, page);
    let old = OFFSET.with(|cell| cell.replace(position));
    set_bar(hwnd, page, position);
    if old == position {
        return;
    }
    // SAFETY: our window; its children move with the contents.
    unsafe {
        ScrollWindowEx(
            hwnd,
            0,
            old - position,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            SW_SCROLLCHILDREN | SW_INVALIDATE | SW_ERASE,
        );
        InvalidateRect(hwnd, ptr::null(), 1);
    }
}

pub(super) fn focus_visible(hwnd: HWND) {
    // SAFETY: handles and RECTs of this thread's windows.
    unsafe {
        let focus = GetFocus();
        let mut rect: RECT = std::mem::zeroed();
        if focus.is_null() || IsChild(hwnd, focus) == 0 || GetWindowRect(focus, &mut rect) == 0 {
            return;
        }
        let mut top = POINT {
            x: rect.left,
            y: rect.top,
        };
        ScreenToClient(hwnd, &mut top);
        let current = OFFSET.with(Cell::get);
        let target = layout::scroll_to(
            current,
            page(hwnd),
            CONTENT.with(Cell::get),
            top.y + current - 8,
            top.y + current + rect.bottom - rect.top + 8,
        );
        if target != current {
            scroll(hwnd, target);
        }
    }
}

pub(super) fn message(hwnd: HWND, message: u32, wparam: WPARAM, _lparam: LPARAM) -> bool {
    let current = OFFSET.with(Cell::get);
    let step = layout::scaled(24, super::measure::dpi(hwnd));
    let next = match message {
        WM_SIZE => current,
        // A touchpad sends parts of a notch (120).
        WM_MOUSEWHEEL => current - i32::from((wparam >> 16) as u16 as i16) * 3 * step / 120,
        WM_VSCROLL => match (wparam & 0xffff) as i32 {
            SB_LINEUP => current - step,
            SB_LINEDOWN => current + step,
            SB_PAGEUP => current - page(hwnd),
            SB_PAGEDOWN => current + page(hwnd),
            SB_TOP => 0,
            SB_BOTTOM => CONTENT.with(Cell::get),
            SB_THUMBTRACK | SB_THUMBPOSITION => ((wparam >> 16) & 0xffff) as i32,
            _ => return false,
        },
        _ => return false,
    };
    scroll(hwnd, next);
    true
}
