//! The «Свой сервер…» window: plain Win32 controls, the password fields
//! `ES_PASSWORD`. It draws `tray::screen::View` by the plan of
//! `tray::layout` and reads its fields; the steps, texts and answers are
//! `tray::screen`, and the install is `own_server::execute`.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::ptr;

use aegis_provision::SecretString;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    DeleteObject, GetSysColor, GetSysColorBrush, SetBkMode, SetTextColor, COLOR_BTNFACE,
    COLOR_BTNTEXT, HFONT, TRANSPARENT,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, SendMessageW, SetForegroundWindow,
    SetWindowPos, ShowWindow, BN_CLICKED, CW_USEDEFAULT, HICON, ICON_BIG, ICON_SMALL,
    SWP_HIDEWINDOW, SWP_NOACTIVATE, SWP_NOCOPYBITS, SWP_NOZORDER, SWP_SHOWWINDOW, SW_RESTORE,
    SW_SHOW, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DPICHANGED, WM_SETICON, WS_CAPTION,
    WS_CLIPCHILDREN, WS_EX_CONTROLPARENT, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_VSCROLL,
};

use super::controls::Controls;
use super::sys::{self, wide};
use super::{deliver, measure, repaint, viewport, Input};
use crate::tray::form::{Auth, FormInput, Secrets};
use crate::tray::icon::Tint;
use crate::tray::l10n::tr;
use crate::tray::layout::{self, Contents, Measures, Slot};
use crate::tray::screen::{Mark, Screen, Tone, View};

pub(crate) const CLASS: &str = "AEGIS.OwnServer";

pub(crate) const ID_AUTH_PASSWORD: u16 = 304;
pub(crate) const ID_AUTH_KEY: u16 = 305;
pub(crate) const ID_KEY_BROWSE: u16 = 308;
pub(super) const ID_STATUS: u16 = 311;
pub(super) const ID_DEVICE_ID: u16 = 314;
pub(super) const ID_DEVICE_NAME: u16 = 315;

/// `BST_CHECKED`.
pub(super) const CHECKED: usize = 1;

thread_local! {
    /// The status control and its colour, read by WM_CTLCOLORSTATIC without
    /// touching the app state.
    static STATUS: Cell<(isize, Tone)> = const { Cell::new((0, Tone::Info)) };
}

/// The title bar's and the taskbar's icon.
struct Icons([HICON; 2]);

impl Icons {
    fn set(hwnd: HWND, dpi: i32) -> Self {
        let icons = [
            sys::make_icon(Tint::Normal, sys::small_icon(dpi)),
            sys::make_icon(Tint::Normal, sys::large_icon(dpi)),
        ];
        for (kind, icon) in [ICON_SMALL, ICON_BIG].into_iter().zip(icons) {
            // SAFETY: our window; the icons live as long as it does.
            unsafe {
                SendMessageW(hwnd, WM_SETICON, kind as usize, icon as isize);
            }
        }
        Self(icons)
    }

    fn destroy(&self) {
        self.0.into_iter().for_each(sys::destroy_icon);
    }
}

pub(crate) struct Dialog {
    pub(crate) hwnd: HWND,
    controls: Controls,
    pub(crate) screen: Screen,
    dpi: i32,
    font: HFONT,
    /// The shown icons are the last; the taskbar may still be drawing the
    /// ones of an earlier scale, so all live as long as the window.
    icons: Vec<Icons>,
}

impl Dialog {
    /// Create and show the window for `screen`.
    pub(crate) fn open(screen: Screen) -> Option<Self> {
        let class = wide(CLASS);
        let title = wide(&format!("Frivane — {}", tr("Own Server", "Свой сервер")));
        // SAFETY: the class is registered by `tray_win::run`.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_CONTROLPARENT,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED
                    | WS_CAPTION
                    | WS_SYSMENU
                    | WS_MINIMIZEBOX
                    | WS_VSCROLL
                    | WS_CLIPCHILDREN,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                layout::CLIENT_WIDTH,
                layout::CLIENT_WIDTH,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            return None;
        }
        viewport::reset();
        let dpi = measure::dpi(hwnd);
        let controls = Controls::build(hwnd);
        STATUS.with(|cell| cell.set((controls.get(Slot::Status) as isize, Tone::Info)));
        let dialog = Self {
            hwnd,
            controls,
            screen,
            dpi,
            font: measure::message_font(dpi),
            icons: vec![Icons::set(hwnd, dpi)],
        };
        dialog.controls.set_font(dialog.font);
        dialog.controls.set_text(Slot::Port, "22");
        dialog.controls.set_text(Slot::User, "root");
        dialog.controls.set_checked(Slot::AuthPassword, true);
        dialog.draw(true);
        // SAFETY: our window.
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            SetFocus(dialog.controls.get(Slot::Host));
        }
        Some(dialog)
    }

    /// The window moved to a monitor with another scale.
    pub(crate) fn rescale(&mut self) {
        let dpi = measure::dpi(self.hwnd);
        if dpi == self.dpi {
            return;
        }
        let font = measure::message_font(dpi);
        self.icons.push(Icons::set(self.hwnd, dpi));
        self.controls.set_font(font);
        delete_font(self.font);
        (self.dpi, self.font) = (dpi, font);
        self.render();
    }

    fn key_mode(&self) -> bool {
        self.controls.checked(Slot::AuthKey)
    }

    fn contents(&self, view: &View, ruler: &measure::Ruler) -> Contents {
        let (device_buttons, buttons) = view
            .buttons
            .iter()
            .map(|button| (*button, ruler.width(button.label())))
            .partition(|(button, _)| button.for_devices());
        Contents {
            form: view.form_enabled,
            key_mode: self.key_mode(),
            sudo: view.password_enabled && !view.form_enabled,
            fingerprint: view.fingerprint.is_some(),
            hash: view.hash_visible,
            buttons,
            device_buttons,
        }
    }

    /// Draw the current view.
    pub(crate) fn render(&self) {
        self.draw(false);
    }

    fn draw(&self, first: bool) {
        let view: View = self.screen.view();
        let c = &self.controls;
        c.set_text(Slot::Fingerprint, view.fingerprint.as_deref().unwrap_or(""));
        for (index, (line, mark)) in view.stages.iter().enumerate() {
            // After the text: marks differ in width and would shift it.
            let mark = match mark {
                Mark::Pending => "",
                Mark::Active => "…",
                Mark::Done => "  ✓",
                Mark::Failed => "  ✗",
            };
            c.set_text(Slot::Stage(index), &format!("{line}{mark}"));
        }
        STATUS.with(|cell| cell.set((c.get(Slot::Status) as isize, view.tone)));
        c.set_text(Slot::Status, &view.status);
        let plan = {
            let ruler = measure::Ruler::new(self.hwnd, self.font);
            let measures = Measures {
                dpi: self.dpi,
                line: ruler.line(),
                status: ruler.wrapped(&view.status, layout::inner(self.dpi)),
                key_browse: ruler.width(&c.text(Slot::KeyBrowse)),
                auth_password: ruler.width(&c.text(Slot::AuthPassword)),
                auth_key: ruler.width(&c.text(Slot::AuthKey)),
            };
            layout::plan(&self.contents(&view, &ruler), measures)
        };
        viewport::fit(self.hwnd, self.dpi, &plan, first);
        let offset = viewport::contents(self.hwnd, plan.height);
        for (slot, hwnd) in c.iter() {
            let rect = plan.rect(slot);
            c.enable(slot, rect.is_some());
            let (rect, show) = match rect {
                Some(rect) => (rect, SWP_SHOWWINDOW),
                None => (layout::NOWHERE, SWP_HIDEWINDOW),
            };
            // SAFETY: our control.
            unsafe {
                SetWindowPos(
                    hwnd,
                    ptr::null_mut(),
                    rect.x,
                    rect.y - offset,
                    rect.width,
                    rect.height,
                    SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOCOPYBITS | show,
                );
            }
        }
        repaint::now(self.hwnd);
        super::keyboard::update(&view);
        let preferred = match view.preferred_field() {
            Some(slot) => c.get(slot),
            None => view
                .default_button()
                .map_or(ptr::null_mut(), |button| c.get(Slot::Button(button))),
        };
        super::keyboard::restore_focus(self.hwnd, preferred);
    }

    pub(crate) fn form_input(&self) -> FormInput {
        let key_path = self.controls.text(Slot::KeyPath);
        FormInput {
            host: self.controls.text(Slot::Host),
            port: self.controls.text(Slot::Port),
            user: self.controls.text(Slot::User),
            auth: if self.key_mode() {
                Auth::Key
            } else {
                Auth::Password
            },
            key_path: (!key_path.is_empty()).then(|| PathBuf::from(key_path)),
            has_password: self.controls.has_text(Slot::Password),
            tcp_only: self.controls.checked(Slot::TcpOnly),
        }
    }

    /// The secrets of the form, read once; the fields are cleared.
    pub(crate) fn take_secrets(&self, auth: Auth) -> Secrets {
        let mut secrets = Secrets::default();
        match auth {
            Auth::Password => {
                secrets.password = self.controls.take_secret(Slot::Password);
                self.controls.clear(Slot::Passphrase);
            }
            Auth::Key => {
                secrets.passphrase = self.controls.take_secret(Slot::Passphrase);
                self.controls.clear(Slot::Password);
            }
        }
        secrets
    }

    /// The sudo password typed in the password field; the field is cleared.
    pub(crate) fn take_password(&self) -> Option<SecretString> {
        self.controls.take_secret(Slot::Password)
    }

    pub(crate) fn hash_text(&self) -> String {
        self.controls.text(Slot::Hash)
    }

    /// The device ID and the device name.
    pub(crate) fn owner_target(&self) -> (String, String) {
        (
            self.controls.text(Slot::DeviceId).trim().to_owned(),
            self.controls.text(Slot::DeviceName).trim().to_owned(),
        )
    }

    pub(crate) fn set_key_path(&self, path: &Path) {
        self.controls
            .set_text(Slot::KeyPath, &path.to_string_lossy());
        self.controls.set_checked(Slot::AuthPassword, false);
        self.controls.set_checked(Slot::AuthKey, true);
    }

    pub(crate) fn focus(&self) {
        // SAFETY: our window.
        unsafe {
            ShowWindow(self.hwnd, SW_RESTORE);
            SetForegroundWindow(self.hwnd);
        }
    }

    /// Clear the secret fields and destroy the window.
    pub(crate) fn close(self) {
        self.controls.clear(Slot::Password);
        self.controls.clear(Slot::Passphrase);
        // SAFETY: our window; nothing uses it afterwards.
        unsafe {
            DestroyWindow(self.hwnd);
        }
        delete_font(self.font);
        self.icons.iter().for_each(Icons::destroy);
        STATUS.with(|cell| cell.set((0, Tone::Info)));
        viewport::reset();
    }
}

pub(super) fn delete_font(font: HFONT) {
    if !font.is_null() {
        // SAFETY: a font of `measure::message_font` no window uses any more.
        unsafe {
            DeleteObject(font);
        }
    }
}

/// The status text's colour; with high contrast, the system's own.
fn status_colour(tone: Tone) -> u32 {
    if sys::high_contrast() {
        // SAFETY: no preconditions.
        return unsafe { GetSysColor(COLOR_BTNTEXT) };
    }
    match tone {
        Tone::Info => 0x0000_0000,
        Tone::Success => 0x0000_6400,
        Tone::Error => 0x0000_00b4,
    }
}

/// The place Windows suggests for the new scale (WM_DPICHANGED).
///
/// # Safety
/// `lparam` is the message's own, valid during the call.
pub(super) unsafe fn accept_dpi(hwnd: HWND, lparam: LPARAM) {
    let rect = *(lparam as *const RECT);
    SetWindowPos(
        hwnd,
        ptr::null_mut(),
        rect.left,
        rect.top,
        rect.right - rect.left,
        rect.bottom - rect.top,
        SWP_NOZORDER | SWP_NOACTIVATE,
    );
}

/// The window procedure of the own-server window. Buttons and closing go to
/// the app's queue; colours are answered here.
pub(crate) unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if repaint::message(hwnd, message, wparam)
        || viewport::message(hwnd, message, wparam, lparam)
        || super::keyboard::activation(hwnd, message, wparam)
    {
        return 0;
    }
    match message {
        WM_COMMAND => {
            let id = (wparam & 0xffff) as u16;
            let code = ((wparam >> 16) & 0xffff) as u32;
            if code == BN_CLICKED {
                deliver(Input::Dialog(id));
            }
            0
        }
        WM_CLOSE => {
            deliver(Input::DialogClose);
            0
        }
        WM_DPICHANGED => {
            // SAFETY: this message's `lparam`.
            unsafe { accept_dpi(hwnd, lparam) };
            deliver(Input::DialogScale);
            0
        }
        WM_CTLCOLORSTATIC => {
            let (status, tone) = STATUS.with(Cell::get);
            if status != 0 && lparam == status {
                // SAFETY: the DC Windows passes for this paint.
                unsafe {
                    SetTextColor(wparam as _, status_colour(tone));
                    SetBkMode(wparam as _, TRANSPARENT as i32);
                    return GetSysColorBrush(COLOR_BTNFACE) as LRESULT;
                }
            }
            // SAFETY: default handling.
            unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
        }
        // SAFETY: default handling.
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}
