//! The «Свой сервер…» window: plain Win32 controls (`EDIT`, `BUTTON`,
//! `STATIC`), the password fields `ES_PASSWORD`. It draws
//! `tray::screen::View` and reads its fields; the steps, texts and answers
//! are `tray::screen`, and the install is `own_server::execute`.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::ptr;

use aegis_provision::SecretString;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, GetSysColorBrush, SetBkMode, SetTextColor, COLOR_BTNFACE,
    HFONT, TRANSPARENT,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GetWindowTextLengthW, GetWindowTextW,
    MoveWindow, SendMessageW, SetForegroundWindow, SetWindowTextW, ShowWindow,
    SystemParametersInfoW, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX,
    BS_AUTORADIOBUTTON, BS_PUSHBUTTON, CW_USEDEFAULT, ES_AUTOHSCROLL, ES_PASSWORD, ES_READONLY,
    HMENU, ICON_BIG, ICON_SMALL, NONCLIENTMETRICSW, SPI_GETNONCLIENTMETRICS, SW_HIDE, SW_SHOW,
    WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_SETFONT, WM_SETICON, WS_BORDER, WS_CAPTION,
    WS_CHILD, WS_EX_CLIENTEDGE, WS_EX_CONTROLPARENT, WS_GROUP, WS_MINIMIZEBOX, WS_OVERLAPPED,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

use super::sys::{self, wide};
use super::{deliver, Input};
use crate::tray::form::{self, Auth, FormInput, Secrets};
use crate::tray::icon::Tint;
use crate::tray::l10n::tr;
use crate::tray::screen::{self, Button, Mark, Screen, Tone, View};
#[path = "owner_fields.rs"]
mod owner_fields;

pub(super) fn show_owner_result(parent: HWND, text: &str) {
    owner_fields::show_result(parent, text);
}

pub(crate) const CLASS: &str = "AEGIS.OwnServer";

const ID_HOST: u16 = 301;
const ID_PORT: u16 = 302;
const ID_USER: u16 = 303;
pub(crate) const ID_AUTH_PASSWORD: u16 = 304;
pub(crate) const ID_AUTH_KEY: u16 = 305;
const ID_PASSWORD: u16 = 306;
const ID_KEY_PATH: u16 = 307;
pub(crate) const ID_KEY_BROWSE: u16 = 308;
const ID_PASSPHRASE: u16 = 309;
const ID_FINGERPRINT: u16 = 310;
const ID_STATUS: u16 = 311;
const ID_HASH: u16 = 312;
/// «Только TCP»: an auto check box; its clicks need no handling.
const ID_TCP_ONLY: u16 = 313;

const WIDTH: i32 = 500;
const HEIGHT: i32 = 690;
const MARGIN: i32 = 16;
const INNER: i32 = 452;
/// `BST_CHECKED`.
const CHECKED: usize = 1;

thread_local! {
    /// The status control and its colour, read by WM_CTLCOLORSTATIC without
    /// touching the app state.
    static STATUS: Cell<(isize, Tone)> = const { Cell::new((0, Tone::Info)) };
}

struct Controls {
    owner: owner_fields::Fields,
    host: HWND,
    port: HWND,
    user: HWND,
    auth_password: HWND,
    auth_key: HWND,
    tcp_only: HWND,
    password: HWND,
    key_path: HWND,
    key_browse: HWND,
    passphrase: HWND,
    fingerprint_label: HWND,
    fingerprint: HWND,
    stages: [HWND; 5],
    status: HWND,
    hash_label: HWND,
    hash: HWND,
    buttons: Vec<(Button, HWND)>,
    labels: Vec<HWND>,
}

pub(crate) struct Dialog {
    pub(crate) hwnd: HWND,
    controls: Controls,
    pub(crate) screen: Screen,
    font: HFONT,
    icon: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
}

fn create(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    rect: (i32, i32, i32, i32),
    id: u16,
) -> HWND {
    let class = wide(class);
    let text = wide(text);
    // SAFETY: NUL-terminated strings; a child of `parent` with id `id`.
    unsafe {
        CreateWindowExW(
            ex_style,
            class.as_ptr(),
            text.as_ptr(),
            style | WS_CHILD | WS_VISIBLE,
            rect.0,
            rect.1,
            rect.2,
            rect.3,
            parent,
            usize::from(id) as HMENU,
            ptr::null_mut(),
            ptr::null(),
        )
    }
}

fn label(parent: HWND, text: &str, x: i32, y: i32, width: i32) -> HWND {
    // SS_NOPREFIX (0x80): an "&" in a path is text, not a mnemonic.
    create(parent, "STATIC", text, 0x80, 0, (x, y, width, 18), 0)
}

fn edit(parent: HWND, id: u16, x: i32, y: i32, width: i32, extra: i32) -> HWND {
    create(
        parent,
        "EDIT",
        "",
        WS_TABSTOP | WS_BORDER | (ES_AUTOHSCROLL | extra) as u32,
        WS_EX_CLIENTEDGE,
        (x, y, width, 24),
        id,
    )
}

fn set_text(hwnd: HWND, text: &str) {
    let text = wide(text);
    // SAFETY: a window this dialog created; NUL-terminated text.
    unsafe {
        SetWindowTextW(hwnd, text.as_ptr());
    }
}

fn text_of(hwnd: HWND) -> String {
    // SAFETY: a window this dialog created.
    let length = unsafe { GetWindowTextLengthW(hwnd) };
    if length <= 0 {
        return String::new();
    }
    let mut units = vec![0u16; length as usize + 1];
    // SAFETY: `units` holds `units.len()` UTF-16 units.
    unsafe {
        GetWindowTextW(hwnd, units.as_mut_ptr(), units.len() as i32);
    }
    sys::from_wide(&units)
}

/// Read a password field into a secret and clear the field. The UTF-16
/// buffer is overwritten by `form::secret_from_utf16`.
fn take_secret(hwnd: HWND) -> Option<SecretString> {
    // SAFETY: a window this dialog created.
    let length = unsafe { GetWindowTextLengthW(hwnd) };
    let secret = if length <= 0 || length as usize > form::FIELD_LIMIT {
        None
    } else {
        let mut units = vec![0u16; length as usize + 1];
        // SAFETY: `units` holds `units.len()` UTF-16 units.
        unsafe {
            GetWindowTextW(hwnd, units.as_mut_ptr(), units.len() as i32);
        }
        form::secret_from_utf16(&mut units)
    };
    set_text(hwnd, "");
    secret
}

fn enable(hwnd: HWND, on: bool) {
    // SAFETY: a window this dialog created.
    unsafe {
        EnableWindow(hwnd, i32::from(on));
    }
}

fn show(hwnd: HWND, on: bool) {
    // SAFETY: a window this dialog created.
    unsafe {
        ShowWindow(hwnd, if on { SW_SHOW } else { SW_HIDE });
    }
}

fn checked(hwnd: HWND) -> bool {
    // SAFETY: a button this dialog created.
    unsafe { SendMessageW(hwnd, BM_GETCHECK, 0, 0) as usize == CHECKED }
}

fn set_checked(hwnd: HWND, on: bool) {
    // SAFETY: a button this dialog created.
    unsafe {
        SendMessageW(hwnd, BM_SETCHECK, usize::from(on), 0);
    }
}

fn message_font() -> HFONT {
    // SAFETY: a zeroed NONCLIENTMETRICSW with its size set is the documented
    // input; the font is deleted with the window.
    unsafe {
        let mut metrics: NONCLIENTMETRICSW = std::mem::zeroed();
        metrics.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        if SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            metrics.cbSize,
            (&mut metrics as *mut NONCLIENTMETRICSW).cast(),
            0,
        ) == 0
        {
            return ptr::null_mut();
        }
        CreateFontIndirectW(&metrics.lfMessageFont)
    }
}

impl Dialog {
    /// Create and show the window for `screen`.
    pub(crate) fn open(screen: Screen) -> Option<Self> {
        let class = wide(CLASS);
        let title = wide(&format!("AEGIS — {}", tr("Own Server", "Свой сервер")));
        // SAFETY: the class is registered by `tray_win::run`.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_CONTROLPARENT,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                WIDTH,
                HEIGHT,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            return None;
        }
        let controls = Self::build(hwnd);
        let font = message_font();
        let icon = sys::make_icon(Tint::Normal);
        let dialog = Self {
            hwnd,
            controls,
            screen,
            font,
            icon,
        };
        dialog.apply_font();
        // SAFETY: our window and icon; the icon is destroyed with the dialog.
        unsafe {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon as isize);
        }
        set_text(dialog.controls.port, "22");
        set_text(dialog.controls.user, "root");
        set_checked(dialog.controls.auth_password, true);
        dialog.render();
        // SAFETY: our window.
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            SetFocus(dialog.controls.host);
        }
        Some(dialog)
    }

    fn build(hwnd: HWND) -> Controls {
        let x = MARGIN;
        let mut labels = vec![
            label(hwnd, tr("Server address", "Адрес сервера"), x, 12, 300),
            label(hwnd, tr("SSH port", "Порт SSH"), x + 336, 12, 116),
            label(hwnd, tr("Login", "Логин"), x, 66, 300),
        ];
        let host = edit(hwnd, ID_HOST, x, 32, 320, 0);
        let port = edit(hwnd, ID_PORT, x + 336, 32, 116, 0);
        let user = edit(hwnd, ID_USER, x, 86, 220, 0);
        let auth_password = create(
            hwnd,
            "BUTTON",
            tr("Password", "Пароль"),
            WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON as u32,
            0,
            (x, 122, 120, 22),
            ID_AUTH_PASSWORD,
        );
        let auth_key = create(
            hwnd,
            "BUTTON",
            tr("Key", "Ключ"),
            BS_AUTORADIOBUTTON as u32,
            0,
            (x + 130, 122, 120, 22),
            ID_AUTH_KEY,
        );
        let tcp_only = create(
            hwnd,
            "BUTTON",
            tr("TCP only (no QUIC)", "Только TCP (без QUIC)"),
            WS_TABSTOP | WS_GROUP | BS_AUTOCHECKBOX as u32,
            0,
            (x + 260, 122, INNER - 260, 22),
            ID_TCP_ONLY,
        );
        let password = edit(hwnd, ID_PASSWORD, x, 148, INNER, ES_PASSWORD);
        let key_path = edit(hwnd, ID_KEY_PATH, x, 184, 300, ES_READONLY);
        let key_browse = create(
            hwnd,
            "BUTTON",
            tr("Choose key file…", "Выбрать файл ключа…"),
            WS_TABSTOP | BS_PUSHBUTTON as u32,
            0,
            (x + 308, 183, 144, 26),
            ID_KEY_BROWSE,
        );
        labels.push(label(
            hwnd,
            tr("Key passphrase", "Парольная фраза ключа"),
            x,
            216,
            300,
        ));
        let passphrase = edit(hwnd, ID_PASSPHRASE, x, 236, INNER, ES_PASSWORD);
        let fingerprint_label = label(
            hwnd,
            tr("Server key fingerprint", "Отпечаток ключа сервера"),
            x,
            272,
            INNER,
        );
        let fingerprint = edit(hwnd, ID_FINGERPRINT, x, 292, INNER, ES_READONLY);
        let stages = std::array::from_fn(|index| {
            create(
                hwnd,
                "STATIC",
                "",
                0x80,
                0,
                (x, 328 + 22 * index as i32, INNER, 20),
                0,
            )
        });
        let status = create(hwnd, "STATIC", "", 0x80, 0, (x, 444, INNER, 92), ID_STATUS);
        STATUS.with(|cell| cell.set((status as isize, Tone::Info)));
        let hash_label = label(
            hwnd,
            tr(
                "SHA-256 of the kit's manifest.json",
                "SHA-256 файла manifest.json комплекта",
            ),
            x,
            540,
            INNER,
        );
        let hash = edit(hwnd, ID_HASH, x, 560, INNER, 0);
        let buttons = screen::ALL_BUTTONS
            .into_iter()
            .map(|button| {
                let handle = create(
                    hwnd,
                    "BUTTON",
                    button.label(),
                    WS_TABSTOP | BS_PUSHBUTTON as u32,
                    0,
                    (0, 0, 10, 10),
                    button.id(),
                );
                (button, handle)
            })
            .collect();
        Controls {
            owner: owner_fields::Fields::new(hwnd),
            host,
            port,
            user,
            auth_password,
            auth_key,
            tcp_only,
            password,
            key_path,
            key_browse,
            passphrase,
            fingerprint_label,
            fingerprint,
            stages,
            status,
            hash_label,
            hash,
            buttons,
            labels,
        }
    }

    fn apply_font(&self) {
        if self.font.is_null() {
            return;
        }
        let mut children = vec![
            self.controls.host,
            self.controls.port,
            self.controls.user,
            self.controls.auth_password,
            self.controls.auth_key,
            self.controls.tcp_only,
            self.controls.password,
            self.controls.key_path,
            self.controls.key_browse,
            self.controls.passphrase,
            self.controls.fingerprint_label,
            self.controls.fingerprint,
            self.controls.status,
            self.controls.hash_label,
            self.controls.hash,
        ];
        children.extend(self.controls.stages);
        children.extend(self.controls.labels.iter().copied());
        children.extend(self.controls.buttons.iter().map(|(_, hwnd)| *hwnd));
        for child in children {
            // SAFETY: our controls and font.
            unsafe {
                SendMessageW(child, WM_SETFONT, self.font as usize, 1);
            }
        }
    }

    fn key_mode(&self) -> bool {
        checked(self.controls.auth_key)
    }

    /// Draw the current view.
    pub(crate) fn render(&self) {
        let view: View = self.screen.view();
        let c = &self.controls;
        c.owner.show(view.form_enabled);
        let key_mode = self.key_mode();
        for hwnd in [
            c.host,
            c.port,
            c.user,
            c.auth_password,
            c.auth_key,
            c.tcp_only,
        ] {
            enable(hwnd, view.form_enabled);
        }
        enable(
            c.password,
            view.password_enabled && (!view.form_enabled || !key_mode),
        );
        for hwnd in [c.key_path, c.key_browse, c.passphrase] {
            enable(hwnd, view.form_enabled && key_mode);
        }
        let fingerprint = view.fingerprint.as_deref().unwrap_or("");
        set_text(c.fingerprint, fingerprint);
        show(c.fingerprint_label, view.fingerprint.is_some());
        show(c.fingerprint, view.fingerprint.is_some());
        for (hwnd, (line, mark)) in c.stages.iter().zip(&view.stages) {
            show(*hwnd, !view.form_enabled);
            let glyph = match mark {
                Mark::Pending => "·",
                Mark::Active => "→",
                Mark::Done => "✓",
                Mark::Failed => "✗",
            };
            set_text(*hwnd, &format!("{glyph}  {line}"));
        }
        STATUS.with(|cell| cell.set((c.status as isize, view.tone)));
        set_text(c.status, &view.status);
        show(c.hash_label, view.hash_visible);
        show(c.hash, view.hash_visible);
        // Visible buttons, right-aligned, in view order.
        let mut x = MARGIN + INNER;
        let mut y = 604;
        for (_, hwnd) in &c.buttons {
            show(*hwnd, false);
        }
        for button in view.buttons.iter().rev() {
            if let Some((_, hwnd)) = c.buttons.iter().find(|(b, _)| b == button) {
                let width = (button.label().chars().count() as i32 * 7 + 28).max(96);
                if x - width < MARGIN {
                    x = MARGIN + INNER;
                    y -= 52;
                }
                x -= width;
                // SAFETY: our control.
                unsafe {
                    MoveWindow(*hwnd, x, y, width, 44, 1);
                }
                show(*hwnd, true);
                enable(*hwnd, true);
                x -= 8;
            }
        }
    }

    pub(crate) fn form_input(&self) -> FormInput {
        let key_path = text_of(self.controls.key_path);
        // SAFETY: our control.
        let password_length = unsafe { GetWindowTextLengthW(self.controls.password) };
        FormInput {
            host: text_of(self.controls.host),
            port: text_of(self.controls.port),
            user: text_of(self.controls.user),
            auth: if self.key_mode() {
                Auth::Key
            } else {
                Auth::Password
            },
            key_path: (!key_path.is_empty()).then(|| PathBuf::from(key_path)),
            has_password: password_length > 0,
            tcp_only: checked(self.controls.tcp_only),
        }
    }

    /// The secrets of the form, read once; the fields are cleared.
    pub(crate) fn take_secrets(&self, auth: Auth) -> Secrets {
        let mut secrets = Secrets::default();
        match auth {
            Auth::Password => {
                secrets.password = take_secret(self.controls.password);
                set_text(self.controls.passphrase, "");
            }
            Auth::Key => {
                secrets.passphrase = take_secret(self.controls.passphrase);
                set_text(self.controls.password, "");
            }
        }
        secrets
    }

    /// The sudo password typed in the password field; the field is cleared.
    pub(crate) fn take_password(&self) -> Option<SecretString> {
        take_secret(self.controls.password)
    }

    pub(crate) fn hash_text(&self) -> String {
        text_of(self.controls.hash)
    }

    pub(crate) fn owner_target(&self) -> (String, String) {
        self.controls.owner.values()
    }

    pub(crate) fn set_key_path(&self, path: &Path) {
        set_text(self.controls.key_path, &path.to_string_lossy());
        set_checked(self.controls.auth_password, false);
        set_checked(self.controls.auth_key, true);
    }

    pub(crate) fn focus(&self) {
        // SAFETY: our window.
        unsafe {
            ShowWindow(self.hwnd, SW_SHOW);
            SetForegroundWindow(self.hwnd);
        }
    }

    /// Clear the secret fields and destroy the window.
    pub(crate) fn close(self) {
        set_text(self.controls.password, "");
        set_text(self.controls.passphrase, "");
        // SAFETY: our window, font and icon; nothing uses them afterwards.
        unsafe {
            DestroyWindow(self.hwnd);
            if !self.font.is_null() {
                DeleteObject(self.font);
            }
            if !self.icon.is_null() {
                windows_sys::Win32::UI::WindowsAndMessaging::DestroyIcon(self.icon);
            }
        }
        STATUS.with(|cell| cell.set((0, Tone::Info)));
    }
}

/// The window procedure of the own-server window. Buttons and closing go to
/// the app's queue; colours are answered here.
pub(crate) unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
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
        WM_CTLCOLORSTATIC => {
            let (status, tone) = STATUS.with(Cell::get);
            if status != 0 && lparam == status {
                let colour: u32 = match tone {
                    Tone::Info => 0x0000_0000,
                    Tone::Success => 0x0000_6400,
                    Tone::Error => 0x0000_00b4,
                };
                // SAFETY: the DC Windows passes for this paint.
                unsafe {
                    SetTextColor(wparam as _, colour);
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
