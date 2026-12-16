//! The controls of the own-server window, created once in the order Tab
//! visits them and found by their place in the plan. Every caption is created
//! right before its field: screen readers take it as the field's name.
use super::dialog::{
    CHECKED, ID_AUTH_KEY, ID_AUTH_PASSWORD, ID_DEVICE_ID, ID_DEVICE_NAME, ID_KEY_BROWSE, ID_STATUS,
};
use super::sys::{self, wide};
use crate::tray::form;
use crate::tray::l10n::tr;
use crate::tray::layout::Slot;
use crate::tray::screen::{Button, ALL_BUTTONS};
use aegis_provision::SecretString;
use std::ptr;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::HFONT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, GetWindowTextLengthW, GetWindowTextW, SendMessageW, SetWindowTextW,
    BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON, BS_PUSHBUTTON, ES_AUTOHSCROLL,
    ES_PASSWORD, ES_READONLY, HMENU, WM_SETFONT, WS_CHILD, WS_EX_CLIENTEDGE, WS_GROUP, WS_TABSTOP,
};

const ID_HOST: u16 = 301;
const ID_PORT: u16 = 302;
const ID_USER: u16 = 303;
const ID_PASSWORD: u16 = 306;
const ID_KEY_PATH: u16 = 307;
const ID_PASSPHRASE: u16 = 309;
const ID_FINGERPRINT: u16 = 310;
const ID_HASH: u16 = 312;
/// «Только TCP»: an auto check box; its clicks need no handling.
const ID_TCP_ONLY: u16 = 313;

/// `SS_NOPREFIX`: an "&" in a path is text, not a mnemonic.
const STATIC_TEXT: u32 = 0x80;
/// `SS_ETCHEDHORZ`: a horizontal line.
const STATIC_LINE: u32 = 0x10;

pub(super) struct Controls(Vec<(Slot, HWND)>);

fn create(parent: HWND, class: &str, text: &str, style: u32, ex_style: u32, id: u16) -> HWND {
    let class = wide(class);
    let text = wide(text);
    // SAFETY: NUL-terminated strings; a hidden child of `parent` with id
    // `id`. The plan sizes and shows it.
    unsafe {
        CreateWindowExW(
            ex_style,
            class.as_ptr(),
            text.as_ptr(),
            style | WS_CHILD,
            0,
            0,
            0,
            0,
            parent,
            usize::from(id) as HMENU,
            ptr::null_mut(),
            ptr::null(),
        )
    }
}

impl Controls {
    pub(super) fn build(parent: HWND) -> Self {
        let mut controls = Self(Vec::new());
        controls.connection(parent);
        controls.progress(parent);
        for button in ALL_BUTTONS
            .into_iter()
            .filter(|button| !button.for_devices())
        {
            controls.button(parent, button);
        }
        controls.add(
            Slot::Divider,
            create(parent, "STATIC", "", STATIC_LINE, 0, 0),
        );
        controls.caption(
            parent,
            Slot::DevicesTitle,
            tr(
                "Devices of a server that is already installed",
                "Устройства уже установленного сервера",
            ),
        );
        controls.caption(
            parent,
            Slot::DeviceIdLabel,
            tr(
                "Exact device ID (from Devices)",
                "Точный ID устройства (из списка)",
            ),
        );
        controls.edit(parent, Slot::DeviceId, ID_DEVICE_ID, 0);
        controls.caption(
            parent,
            Slot::DeviceNameLabel,
            tr(
                "Device name (invitation or rename)",
                "Имя устройства (приглашение или переименование)",
            ),
        );
        controls.edit(parent, Slot::DeviceName, ID_DEVICE_NAME, 0);
        for button in ALL_BUTTONS
            .into_iter()
            .filter(|button| button.for_devices())
        {
            controls.button(parent, button);
        }
        controls
    }

    fn connection(&mut self, parent: HWND) {
        self.caption(
            parent,
            Slot::HostLabel,
            tr("Server address", "Адрес сервера"),
        );
        self.edit(parent, Slot::Host, ID_HOST, 0);
        self.caption(parent, Slot::PortLabel, tr("SSH port", "Порт SSH"));
        self.edit(parent, Slot::Port, ID_PORT, 0);
        self.caption(parent, Slot::UserLabel, tr("Login", "Логин"));
        self.edit(parent, Slot::User, ID_USER, 0);
        self.caption(parent, Slot::AuthLabel, tr("Sign in with", "Способ входа"));
        let first = WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON as u32;
        self.mark(
            parent,
            Slot::AuthPassword,
            tr("Password", "Пароль"),
            first,
            ID_AUTH_PASSWORD,
        );
        self.mark(
            parent,
            Slot::AuthKey,
            tr("Key", "Ключ"),
            BS_AUTORADIOBUTTON as u32,
            ID_AUTH_KEY,
        );
        // WS_GROUP: the arrow keys stay inside the two radio buttons.
        let label = tr("Password", "Пароль");
        let handle = create(parent, "STATIC", label, STATIC_TEXT | WS_GROUP, 0, 0);
        self.add(Slot::PasswordLabel, handle);
        self.edit(parent, Slot::Password, ID_PASSWORD, ES_PASSWORD);
        self.caption(
            parent,
            Slot::KeyLabel,
            tr("Private key file", "Файл приватного ключа"),
        );
        self.edit(parent, Slot::KeyPath, ID_KEY_PATH, ES_READONLY);
        self.mark(
            parent,
            Slot::KeyBrowse,
            tr("Choose key file…", "Выбрать файл ключа…"),
            WS_TABSTOP | BS_PUSHBUTTON as u32,
            ID_KEY_BROWSE,
        );
        self.caption(
            parent,
            Slot::PassphraseLabel,
            tr("Key passphrase", "Парольная фраза ключа"),
        );
        self.edit(parent, Slot::Passphrase, ID_PASSPHRASE, ES_PASSWORD);
        self.mark(
            parent,
            Slot::TcpOnly,
            tr("TCP only (no QUIC)", "Только TCP (без QUIC)"),
            WS_TABSTOP | WS_GROUP | BS_AUTOCHECKBOX as u32,
            ID_TCP_ONLY,
        );
    }

    fn progress(&mut self, parent: HWND) {
        for index in 0..5 {
            self.caption(parent, Slot::Stage(index), "");
        }
        let status = create(parent, "STATIC", "", STATIC_TEXT, 0, ID_STATUS);
        self.add(Slot::Status, status);
        self.caption(
            parent,
            Slot::FingerprintLabel,
            tr("Server key fingerprint", "Отпечаток ключа сервера"),
        );
        self.edit(parent, Slot::Fingerprint, ID_FINGERPRINT, ES_READONLY);
        self.caption(
            parent,
            Slot::HashLabel,
            tr(
                "SHA-256 of the kit's manifest.json",
                "SHA-256 файла manifest.json комплекта",
            ),
        );
        self.edit(parent, Slot::Hash, ID_HASH, 0);
    }

    fn add(&mut self, slot: Slot, hwnd: HWND) {
        self.0.push((slot, hwnd));
    }

    fn caption(&mut self, parent: HWND, slot: Slot, text: &str) {
        self.add(slot, create(parent, "STATIC", text, STATIC_TEXT, 0, 0));
    }

    fn edit(&mut self, parent: HWND, slot: Slot, id: u16, extra: i32) {
        let style = WS_TABSTOP | (ES_AUTOHSCROLL | extra) as u32;
        let handle = create(parent, "EDIT", "", style, WS_EX_CLIENTEDGE, id);
        self.add(slot, handle);
    }

    fn mark(&mut self, parent: HWND, slot: Slot, text: &str, style: u32, id: u16) {
        self.add(slot, create(parent, "BUTTON", text, style, 0, id));
    }

    fn button(&mut self, parent: HWND, button: Button) {
        let style = WS_TABSTOP | BS_PUSHBUTTON as u32;
        self.mark(
            parent,
            Slot::Button(button),
            button.label(),
            style,
            button.id(),
        );
    }

    pub(super) fn get(&self, slot: Slot) -> HWND {
        self.0
            .iter()
            .find(|(candidate, _)| *candidate == slot)
            .map_or(ptr::null_mut(), |(_, hwnd)| *hwnd)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (Slot, HWND)> + '_ {
        self.0.iter().copied()
    }

    pub(super) fn set_font(&self, font: HFONT) {
        for (_, hwnd) in self.iter() {
            // SAFETY: our controls and font.
            unsafe {
                SendMessageW(hwnd, WM_SETFONT, font as usize, 1);
            }
        }
    }

    /// Unchanged text is left alone, so nothing flickers.
    pub(super) fn set_text(&self, slot: Slot, text: &str) {
        let hwnd = self.get(slot);
        if text_of(hwnd) == text {
            return;
        }
        let text = wide(text);
        // SAFETY: our control; NUL-terminated text.
        unsafe {
            SetWindowTextW(hwnd, text.as_ptr());
        }
    }

    pub(super) fn text(&self, slot: Slot) -> String {
        text_of(self.get(slot))
    }

    pub(super) fn has_text(&self, slot: Slot) -> bool {
        // SAFETY: our control.
        unsafe { GetWindowTextLengthW(self.get(slot)) > 0 }
    }

    /// Empty a secret field without reading it.
    pub(super) fn clear(&self, slot: Slot) {
        // SAFETY: our control; an empty NUL-terminated text.
        unsafe {
            SetWindowTextW(self.get(slot), [0u16].as_ptr());
        }
    }

    /// Read a secret field and clear it. The UTF-16 buffer is overwritten by
    /// `form::secret_from_utf16`.
    pub(super) fn take_secret(&self, slot: Slot) -> Option<SecretString> {
        let hwnd = self.get(slot);
        // SAFETY: our control.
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
        self.clear(slot);
        secret
    }

    pub(super) fn checked(&self, slot: Slot) -> bool {
        // SAFETY: our button.
        unsafe { SendMessageW(self.get(slot), BM_GETCHECK, 0, 0) as usize == CHECKED }
    }

    pub(super) fn set_checked(&self, slot: Slot, on: bool) {
        // SAFETY: our button.
        unsafe {
            SendMessageW(self.get(slot), BM_SETCHECK, usize::from(on), 0);
        }
    }

    pub(super) fn enable(&self, slot: Slot, on: bool) {
        // SAFETY: our control.
        unsafe {
            EnableWindow(self.get(slot), i32::from(on));
        }
    }
}

fn text_of(hwnd: HWND) -> String {
    // SAFETY: a window this module created.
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
