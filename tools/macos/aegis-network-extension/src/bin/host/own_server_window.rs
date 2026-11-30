//! Own-server window. The phase rules live in `aegis-provision` (`screen`);
//! this file draws them and calls the C API in `libaegis_provision.dylib`.
//! Password, key and passphrase are wiped on cancel, failure, success and
//! when the window closes. They are not written to the diagnostics log.
//! A fresh install hands its invitation to the menu's join flow, so this
//! Mac joins the server it just installed; "Invite a device" saves the
//! invitation as an `.aegis-invite` file for another device.

use std::cell::{Cell, RefCell};
use std::ffi::{c_char, c_void, CStr, CString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{mpsc, Mutex, OnceLock};

use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{define_class, msg_send, sel, MainThreadMarker, MainThreadOnly};
use objc2_foundation::{NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};
use zeroize::{Zeroize, Zeroizing};

use crate::appkit::{
    NSAlert, NSApplication, NSButton, NSColor, NSFont, NSOpenPanel, NSSecureTextField, NSTextField,
    NSView, NSWindow, ALERT_FIRST_BUTTON, ALERT_STYLE_INFORMATIONAL, MODAL_RESPONSE_OK,
};
use aegis_network_extension::invite_package::InvitePackage;
#[path = "own_server_lifecycle.rs"]
mod owner_lifecycle;
#[path = "own_server_style.rs"]
mod style;
use aegis_network_extension::menu_l10n::tr;
use aegis_network_extension::own_server_load::{
    base64_standard_decode, confirmation_shows_full_fingerprint, fingerprint_surface,
    host_signature_valid, own_server_view, secret_surface, select_bundle_resource,
    select_provision_library, select_server_packages, signed_by_same_team, OwnServerPhase as Phase,
};
use style::{layout_frames, placeholder, style_button, style_entry, Kind};

const WIDTH: f64 = 520.0;
const HEIGHT: f64 = 780.0;
const SAMPLE_FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthMode {
    Password,
    Key,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Intent {
    Manage,
    Install,
    Update,
    Invite,
    /// "Remove server" opened the form; its button removes with the SSH
    /// access typed again.
    Remove,
}

struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct ZBuf(Vec<u8>);

impl Drop for ZBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZBuf {
    fn from_secret(secret: &Secret) -> Option<Self> {
        if secret.0.is_empty() || secret.0.as_bytes().contains(&0) {
            return None;
        }
        let mut bytes = secret.0.as_bytes().to_vec();
        bytes.push(0);
        Some(Self(bytes))
    }

    fn ptr(&self) -> *const c_char {
        self.0.as_ptr().cast()
    }
}

struct Fields {
    window: Retained<NSWindow>,
    host: Retained<NSTextField>,
    port: Retained<NSTextField>,
    user: Retained<NSTextField>,
    password: Retained<NSSecureTextField>,
    key: Retained<NSSecureTextField>,
    passphrase: Retained<NSSecureTextField>,
    status: Retained<NSTextField>,
    stage: Retained<NSTextField>,
    fingerprint: Retained<NSTextField>,
    password_button: Retained<NSButton>,
    key_button: Retained<NSButton>,
    key_file: Retained<NSButton>,
    install: Retained<NSButton>,
    accept: Retained<NSButton>,
    reject: Retained<NSButton>,
    update: Retained<NSButton>,
    invite: Retained<NSButton>,
    remove: Retained<NSButton>,
    devices: Retained<NSButton>,
    /// «Только TCP»: a new server without enrolled QUIC. Shown only on the
    /// install form; an update keeps what the server offers.
    tcp_only: Retained<NSButton>,
    server: Retained<NSTextField>,
    form_labels: Vec<Retained<NSTextField>>,
    faces: Vec<style::Face>,
    wells: style::Wells,
    heading: Retained<NSTextField>,
    subheading: Retained<NSTextField>,
}

struct UiState {
    fields: Fields,
    phase: Phase,
    auth: AuthMode,
    intent: Intent,
    /// The «Только TCP» toggle of the install form.
    tcp_only: bool,
    installed: bool,
    saved_fingerprint: Option<String>,
    saved_host: String,
    saved_port: u16,
    saved_user: String,
    device_id: String,
}

thread_local! {
    static UI: RefCell<Option<UiState>> = const { RefCell::new(None) };
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

static ANSWER: Mutex<Option<mpsc::Sender<bool>>> = Mutex::new(None);

#[repr(C)]
#[derive(Copy, Clone)]
struct ProvisionPackage {
    bytes: *const u8,
    len: usize,
}

type InstallFn = unsafe extern "C" fn(
    *const c_char,
    *const ProvisionPackage,
    usize,
    *const u8,
    *const c_char,
    *const c_char,
    *const c_char,
    Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    Option<extern "C" fn(i32, *const c_char, *const c_char, *mut c_void)>,
    Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    *mut c_void,
    *mut *mut c_char,
    *mut *mut c_char,
) -> i32;

type RemoveFn = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
    Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    *mut c_void,
    *mut *mut c_char,
    *mut *mut c_char,
) -> i32;

type FreeFn = unsafe extern "C" fn(*mut c_char);

struct Library {
    _handle: *mut c_void,
    install: InstallFn,
    remove: RemoveFn,
    free: FreeFn,
    owner: owner_lifecycle::OwnerFn,
}

unsafe impl Send for Library {}
unsafe impl Sync for Library {}

static LIB: OnceLock<Option<Library>> = OnceLock::new();

pub fn open(mtm: MainThreadMarker) {
    present(mtm, None);
}

pub fn open_preview(mtm: MainThreadMarker, mode: &str) {
    present(mtm, Some(mode));
}

fn present(mtm: MainThreadMarker, preview: Option<&str>) {
    UI.with(|ui| {
        if ui.borrow().is_none() {
            *ui.borrow_mut() = Some(build(mtm));
        }
    });
    if let Some(mode) = preview {
        apply_preview(mtm, mode);
    } else if marker().is_some() {
        UI.with(|ui| {
            if let Some(state) = ui.borrow_mut().as_mut() {
                state.installed = true;
                state.phase = Phase::Settings;
            }
        });
    }
    apply(mtm);
    UI.with(|ui| {
        if let Some(state) = ui.borrow().as_ref() {
            state.fields.window.center();
            state.fields.window.makeKeyAndOrderFront(None);
        }
    });
    NSApplication::sharedApplication(mtm).activate();
    if let Ok(path) = std::env::var("AEGIS_OWN_SERVER_SHOT") {
        if !path.is_empty() {
            save_window_shot(&path);
        }
    }
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGWindowListCreateImage(
        rect: NSRect,
        list_option: u32,
        window_id: u32,
        image_option: u32,
    ) -> *mut c_void;
    fn CGImageRelease(image: *mut c_void);
}

fn save_window_shot(path: &str) {
    UI.with(|ui| {
        let binding = ui.borrow();
        let Some(state) = binding.as_ref() else {
            return;
        };
        let frame: NSRect = unsafe { msg_send![&state.fields.window, frame] };
        let number: isize = unsafe { msg_send![&state.fields.window, windowNumber] };
        if number > 0 {
            let image = unsafe { CGWindowListCreateImage(frame, 8, number as u32, 1) };
            if !image.is_null() && write_cgimage_png(image, path) {
                unsafe { CGImageRelease(image) };
                return;
            }
            if !image.is_null() {
                unsafe { CGImageRelease(image) };
            }
        }
        let Some(view) = state.fields.window.contentView() else {
            return;
        };
        let bounds: NSRect = unsafe { msg_send![&*view, bounds] };
        unsafe {
            let _: () = msg_send![&*view, display];
        }
        let data: Option<Retained<NSObject>> =
            unsafe { msg_send![&*view, dataWithPDFInsideRect: bounds] };
        let Some(data) = data else {
            return;
        };
        let path = NSString::from_str(path);
        let _: bool = unsafe { msg_send![&*data, writeToFile: &*path, atomically: true] };
    });
}

fn write_cgimage_png(image: *mut c_void, path: &str) -> bool {
    unsafe {
        let Some(class) = objc2::runtime::AnyClass::get(c"NSBitmapImageRep") else {
            return false;
        };
        let rep: *mut AnyObject = msg_send![class, alloc];
        let rep: *mut AnyObject = msg_send![rep, initWithCGImage: image];
        if rep.is_null() {
            return false;
        }
        let data: *mut AnyObject =
            msg_send![rep, representationUsingType: 4usize, properties: ptr::null::<AnyObject>()];
        if data.is_null() {
            let _: () = msg_send![rep, release];
            return false;
        }
        let path = NSString::from_str(path);
        let ok: bool = msg_send![data, writeToFile: &*path, atomically: true];
        let _: () = msg_send![rep, release];
        ok
    }
}

fn apply_preview(mtm: MainThreadMarker, mode: &str) {
    let _ = mtm;
    UI.with(|ui| {
        let mut binding = ui.borrow_mut();
        let Some(state) = binding.as_mut() else {
            return;
        };
        match mode {
            "fingerprint" => {
                state.phase = Phase::Fingerprint;
                state
                    .fields
                    .fingerprint
                    .setStringValue(&ns(SAMPLE_FINGERPRINT));
            }
            "progress" => {
                state.phase = Phase::Progress;
                state.fields.stage.setStringValue(&ns(&format!(
                    "{}\n3 / 5",
                    tr("Installing", "Устанавливаем")
                )));
            }
            "settings" => {
                state.installed = true;
                state.phase = Phase::Settings;
                state.device_id = "own-preview".into();
            }
            "error" => {
                state.phase = Phase::Error;
                state.fields.status.setStringValue(&ns(tr(
                    "Could not connect to the server.",
                    "Не удалось подключиться к серверу.",
                )));
            }
            "key" => {
                state.phase = Phase::Form;
                state.auth = AuthMode::Key;
            }
            "tcp-only" => {
                state.phase = Phase::Form;
                state.tcp_only = true;
            }
            "update" | "remove" => {
                state.installed = true;
                state.phase = Phase::Form;
                state.intent = if mode == "update" {
                    Intent::Update
                } else {
                    Intent::Remove
                };
            }
            _ => state.phase = Phase::Form,
        }
    });
}

fn build(mtm: MainThreadMarker) -> UiState {
    let frame = NSRect {
        origin: NSPoint { x: 0.0, y: 0.0 },
        size: NSSize {
            width: WIDTH,
            height: HEIGHT,
        },
    };
    let window = NSWindow::initWithContentRect_styleMask_backing_defer(
        NSWindow::alloc(mtm),
        frame,
        15,
        2,
        false,
    );
    window.setTitle(&ns(tr("Own server", "Свой сервер")));
    window.setBackgroundColor(Some(&color(mtm, style::BACKGROUND)));
    window.setReleasedWhenClosed(false);
    // Saved Application State would persist whatever was typed into the fields.
    let surface = secret_surface();
    unsafe {
        let _: () = msg_send![&window, setRestorable: surface.restorable];
    }
    let content = window.contentView().expect("window content");
    let backdrop = NSTextField::labelWithString(mtm, &ns(""));
    backdrop.setDrawsBackground(true);
    backdrop.setBackgroundColor(Some(&color(mtm, style::BACKGROUND)));
    backdrop.setTextColor(Some(&color(mtm, style::BACKGROUND)));
    place(
        &backdrop,
        NSRect {
            origin: NSPoint { x: 0.0, y: 0.0 },
            size: NSSize {
                width: WIDTH,
                height: HEIGHT,
            },
        },
    );
    content.addSubview(&backdrop);
    let controller: Retained<OwnServerController> =
        unsafe { msg_send![OwnServerController::alloc(mtm), init] };
    let delegate: &AnyObject = &controller;
    window.setDelegate(Some(delegate));

    let mut y = 20.0;
    let mut labels = Vec::new();
    let settings = caption(mtm, &content, &mut labels, &mut y, tr("Server", "Сервер"));
    labels.pop();
    let update = button(
        mtm,
        &content,
        &controller,
        sel!(updateServer:),
        tr("Update server", "Обновить сервер"),
        &mut y,
    );
    let invite = button(
        mtm,
        &content,
        &controller,
        sel!(inviteDevice:),
        tr("Invite a device", "Пригласить устройство"),
        &mut y,
    );
    let remove = button(
        mtm,
        &content,
        &controller,
        sel!(removeServer:),
        tr("Remove server", "Удалить сервер"),
        &mut y,
    );
    let devices = button(
        mtm,
        &content,
        &controller,
        sel!(manageDevices:),
        tr("Devices and certificates…", "Устройства и сертификаты…"),
        &mut y,
    );
    y += 8.0;
    let heading = NSTextField::labelWithString(
        mtm,
        &ns(tr("Connect your own server", "Подключить свой сервер")),
    );
    heading.setFont(Some(&NSFont::boldSystemFontOfSize(mtm, 20.0)));
    heading.setTextColor(Some(&color(mtm, 0x00E6_EDF7)));
    content.addSubview(&heading);
    let subheading = NSTextField::labelWithString(
        mtm,
        &ns(tr(
            "Server address and SSH access. The password and key are used once and not saved.",
            "Адрес сервера и доступ по SSH. Пароль и ключ используются один раз и не сохраняются.",
        )),
    );
    subheading.setFont(Some(&NSFont::systemFontOfSize(mtm, 13.0)));
    unsafe {
        let _: () = msg_send![&subheading, setMaximumNumberOfLines: 2isize];
        let _: () = msg_send![&subheading, setUsesSingleLineMode: false];
        let cell: *mut AnyObject = msg_send![&subheading, cell];
        if !cell.is_null() {
            let _: () = msg_send![cell, setWraps: true];
        }
    }
    subheading.setTextColor(Some(&color(mtm, 0x0094_A3B8)));
    content.addSubview(&subheading);
    caption(
        mtm,
        &content,
        &mut labels,
        &mut y,
        tr("Server address", "Адрес сервера"),
    );
    let host = field(mtm, &content, &mut y);
    placeholder(mtm, &host, "203.0.113.10");
    caption(
        mtm,
        &content,
        &mut labels,
        &mut y,
        tr("SSH port", "Порт SSH"),
    );
    let port = field(mtm, &content, &mut y);
    port.setStringValue(&ns("22"));
    caption(mtm, &content, &mut labels, &mut y, tr("Login", "Логин"));
    let user = field(mtm, &content, &mut y);
    placeholder(mtm, &user, "root");
    caption(
        mtm,
        &content,
        &mut labels,
        &mut y,
        tr("Sign in with", "Способ входа"),
    );
    let password_button = choice(
        mtm,
        &content,
        &controller,
        sel!(authPassword:),
        tr("Password", "Пароль"),
        (24.0, y, 220.0),
    );
    let key_button = choice(
        mtm,
        &content,
        &controller,
        sel!(authKey:),
        tr("Key", "Ключ"),
        (260.0, y, 220.0),
    );
    y += 56.0;
    let password = secret_field(mtm, &content, &mut y, 48.0);
    placeholder(mtm, &password, tr("SSH password", "Пароль SSH"));
    let key = secret_field(mtm, &content, &mut y, 96.0);
    placeholder(
        mtm,
        &key,
        tr(
            "Paste the private key (-----BEGIN … KEY-----) or choose a file below",
            "Вставьте приватный ключ (-----BEGIN … KEY-----) или выберите файл ниже",
        ),
    );
    // A PEM is more than one line. The secure cell still echoes bullets.
    unsafe {
        let _: () = msg_send![&key, setUsesSingleLineMode: false];
        let _: () = msg_send![&key, setMaximumNumberOfLines: 8isize];
    }
    let key_file = button(
        mtm,
        &content,
        &controller,
        sel!(chooseKey:),
        tr("Choose key file…", "Выбрать файл ключа…"),
        &mut y,
    );
    let passphrase = secret_field(mtm, &content, &mut y, 48.0);
    placeholder(
        mtm,
        &passphrase,
        tr("Key passphrase, if any", "Парольная фраза ключа, если есть"),
    );
    let tcp_only = choice(
        mtm,
        &content,
        &controller,
        sel!(toggleTcpOnly:),
        tr("TCP only", "Только TCP"),
        (24.0, y, WIDTH - 48.0),
    );
    y += 56.0;
    let install = button(
        mtm,
        &content,
        &controller,
        sel!(install:),
        tr("Install server", "Установить сервер"),
        &mut y,
    );
    let accept = button(
        mtm,
        &content,
        &controller,
        sel!(acceptHost:),
        tr("This is my server", "Это мой сервер"),
        &mut y,
    );
    let reject = button(
        mtm,
        &content,
        &controller,
        sel!(rejectHost:),
        tr("Cancel", "Отмена"),
        &mut y,
    );
    let stage = caption(mtm, &content, &mut labels, &mut y, "");
    let fingerprint = caption(mtm, &content, &mut labels, &mut y, "");
    let status = caption(mtm, &content, &mut labels, &mut y, "");
    labels.truncate(labels.len().saturating_sub(3));
    stage.setFont(Some(&NSFont::boldSystemFontOfSize(mtm, 22.0)));
    stage.setTextColor(Some(&color(mtm, 0x00E6_EDF7)));
    fingerprint.setTextColor(Some(&color(mtm, 0x00E6_EDF7)));
    show_fingerprint_in_full(mtm, &fingerprint);
    place(&stage, row(36.0, 88.0));
    place(&fingerprint, row(36.0, 72.0));
    place(&status, row(HEIGHT - 72.0, 40.0));
    let faces = [
        (&password_button, Kind::Segment),
        (&key_button, Kind::Segment),
        (&key_file, Kind::Secondary),
        (&install, Kind::Primary),
        (&accept, Kind::Primary),
        (&reject, Kind::Secondary),
        (&update, Kind::Secondary),
        (&invite, Kind::Secondary),
        (&remove, Kind::Danger),
        (&devices, Kind::Secondary),
        (&tcp_only, Kind::Check),
    ]
    .into_iter()
    .map(|(button, kind)| style::face(mtm, &content, button, kind))
    .collect();
    let wells = style::wells(
        mtm,
        &content,
        [&host, &port, &user, &password, &key, &passphrase],
    );
    remember_controller(controller);

    let mut state = UiState {
        fields: Fields {
            window,
            host,
            port,
            user,
            password,
            key,
            passphrase,
            status,
            stage,
            fingerprint,
            password_button,
            key_button,
            key_file,
            install,
            accept,
            reject,
            update,
            invite,
            remove,
            devices,
            tcp_only,
            server: settings,
            form_labels: labels,
            faces,
            wells,
            heading,
            subheading,
        },
        phase: Phase::Form,
        auth: AuthMode::Password,
        intent: Intent::Install,
        tcp_only: false,
        installed: false,
        saved_fingerprint: None,
        saved_host: String::new(),
        saved_port: 22,
        saved_user: String::new(),
        device_id: String::new(),
    };
    if let Some(saved) = marker() {
        state.installed = true;
        state.saved_host = saved.host;
        state.saved_port = saved.port;
        state.saved_user = saved.user;
        state.saved_fingerprint = saved.fingerprint;
        state.device_id = saved.device_id;
        state.phase = Phase::Settings;
        state.fields.host.setStringValue(&ns(&state.saved_host));
        state
            .fields
            .port
            .setStringValue(&ns(&state.saved_port.to_string()));
        state.fields.user.setStringValue(&ns(&state.saved_user));
    }
    state
}

fn remember_controller(controller: Retained<OwnServerController>) {
    CONTROLLER.with(|slot| *slot.borrow_mut() = Some(controller));
}

thread_local! {
    static CONTROLLER: RefCell<Option<Retained<OwnServerController>>> = const { RefCell::new(None) };
}

fn ns(text: &str) -> Retained<NSString> {
    NSString::from_str(text)
}

fn color(mtm: MainThreadMarker, hex: u32) -> Retained<NSColor> {
    let red = ((hex >> 16) & 0xff) as f64 / 255.0;
    let green = ((hex >> 8) & 0xff) as f64 / 255.0;
    let blue = (hex & 0xff) as f64 / 255.0;
    NSColor::colorWithCalibratedRed_green_blue_alpha(mtm, red, green, blue, 1.0)
}

fn place(view: &AnyObject, rect: NSRect) {
    unsafe {
        let _: () = msg_send![view, setFrame: rect];
    }
}

fn row(y_from_top: f64, height: f64) -> NSRect {
    NSRect {
        origin: NSPoint {
            x: 24.0,
            y: HEIGHT - y_from_top - height,
        },
        size: NSSize {
            width: WIDTH - 48.0,
            height,
        },
    }
}

fn caption(
    mtm: MainThreadMarker,
    content: &NSView,
    labels: &mut Vec<Retained<NSTextField>>,
    y: &mut f64,
    text: &str,
) -> Retained<NSTextField> {
    let label = NSTextField::labelWithString(mtm, &ns(text));
    label.setTextColor(Some(&color(mtm, 0x0094_A3B8)));
    label.setFont(Some(&NSFont::systemFontOfSize(mtm, 13.0)));
    place(&label, row(*y, 18.0));
    content.addSubview(&label);
    *y += 22.0;
    labels.push(label.clone());
    label
}

fn field(mtm: MainThreadMarker, content: &NSView, y: &mut f64) -> Retained<NSTextField> {
    let item = NSTextField::initWithFrame(NSTextField::alloc(mtm), row(*y, 48.0));
    style_entry(mtm, &item);
    content.addSubview(&item);
    *y += 56.0;
    item
}

fn secret_field(
    mtm: MainThreadMarker,
    content: &NSView,
    y: &mut f64,
    height: f64,
) -> Retained<NSSecureTextField> {
    let surface = secret_surface();
    assert_eq!(surface.widget, "NSSecureTextField");
    let item = NSSecureTextField::initWithFrame(NSSecureTextField::alloc(mtm), row(*y, height));
    style::style_secret(mtm, &item);
    harden_secret(&item, surface.autofill, surface.undo);
    content.addSubview(&item);
    *y += height + 8.0;
    item
}

fn harden_secret(field: &NSSecureTextField, autofill: bool, undo: bool) {
    // The AppKit constants, not a guessed string. "password" is what AutoFill
    // and Keychain watch for; a one-time code is not offered to the keychain.
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {
        static NSTextContentTypePassword: *const AnyObject;
        static NSTextContentTypeOneTimeCode: *const AnyObject;
    }
    let content_type = unsafe {
        if autofill {
            NSTextContentTypePassword
        } else {
            NSTextContentTypeOneTimeCode
        }
    };
    unsafe {
        let _: () = msg_send![field, setAutomaticTextCompletionEnabled: autofill];
        let _: () = msg_send![field, setAllowsCharacterPickerTouchBarItem: false];
        if !content_type.is_null() {
            let _: () = msg_send![field, setContentType: content_type];
        }
        let writing_tools = sel!(setAllowsWritingTools:);
        let responds: bool = msg_send![field, respondsToSelector: writing_tools];
        if responds {
            let _: () = msg_send![field, setAllowsWritingTools: false];
        }
        if !undo {
            discard_undo(field);
        }
    }
}

fn show_fingerprint_in_full(mtm: MainThreadMarker, field: &NSTextField) {
    let surface = fingerprint_surface();
    field.setEditable(surface.editable);
    field.setFont(Some(&NSFont::userFixedPitchFontOfSize(mtm, 13.0)));
    unsafe {
        let _: () = msg_send![field, setSelectable: surface.selectable];
        let _: () = msg_send![field, setMaximumNumberOfLines: surface.max_lines];
        let _: () = msg_send![field, setUsesSingleLineMode: !surface.wraps];
        let cell: *mut AnyObject = msg_send![field, cell];
        if !cell.is_null() && surface.wraps {
            let _: () = msg_send![cell, setWraps: true];
            // NSLineBreakByCharWrapping. A single-line label ellipsizes the tail,
            // so the operator would confirm a prefix of the host key.
            let _: () = msg_send![cell, setLineBreakMode: 1isize];
            let _: () = msg_send![cell, setTruncatesLastVisibleLine: false];
        }
    }
}

fn discard_undo(object: &AnyObject) {
    unsafe {
        let undo: *mut AnyObject = msg_send![object, undoManager];
        if !undo.is_null() {
            let _: () = msg_send![undo, removeAllActions];
            let _: () = msg_send![undo, disableUndoRegistration];
        }
    }
}

fn button(
    mtm: MainThreadMarker,
    content: &NSView,
    target: &OwnServerController,
    action: objc2::runtime::Sel,
    title: &str,
    y: &mut f64,
) -> Retained<NSButton> {
    let any: &AnyObject = target;
    let item = NSButton::buttonWithTitle_target_action(mtm, &ns(title), Some(any), Some(action));
    place(&item, row(*y, 48.0));
    style_button(mtm, &item);
    content.addSubview(&item);
    *y += 56.0;
    item
}

#[allow(clippy::too_many_arguments)] // Position is separate from the shared button inputs.
fn choice(
    mtm: MainThreadMarker,
    content: &NSView,
    target: &OwnServerController,
    action: objc2::runtime::Sel,
    title: &str,
    frame: (f64, f64, f64),
) -> Retained<NSButton> {
    let (x, y, width) = frame;
    let any: &AnyObject = target;
    let item = NSButton::buttonWithTitle_target_action(mtm, &ns(title), Some(any), Some(action));
    place(
        &item,
        NSRect {
            origin: NSPoint {
                x,
                y: HEIGHT - y - 48.0,
            },
            size: NSSize {
                width,
                height: 48.0,
            },
        },
    );
    style_button(mtm, &item);
    content.addSubview(&item);
    item
}

fn hide(view: &AnyObject, hidden: bool) {
    unsafe {
        let _: () = msg_send![view, setHidden: hidden];
    }
}

fn apply(mtm: MainThreadMarker) {
    UI.with(|ui| {
        let binding = ui.borrow();
        let Some(state) = binding.as_ref() else {
            return;
        };
        let view = own_server_view(state.phase, state.installed);
        let form = view.form;
        let settings = view.settings;
        let fingerprint = view.fingerprint;
        let progress = view.progress;
        let password = state.auth == AuthMode::Password;
        hide(&state.fields.host, !form);
        hide(&state.fields.port, !form);
        hide(&state.fields.user, !form);
        hide(&state.fields.password, !form || !password);
        hide(&state.fields.key, !form || password);
        hide(&state.fields.passphrase, !form || password);
        hide(&state.fields.password_button, !form);
        hide(&state.fields.key_button, !form);
        hide(&state.fields.key_file, !form || password);
        hide(&state.fields.install, !form);
        let carriers = form && state.intent == Intent::Install;
        hide(&state.fields.tcp_only, !carriers);
        hide(&state.fields.accept, !fingerprint);
        hide(&state.fields.reject, !fingerprint);
        hide(&state.fields.fingerprint, !fingerprint);
        hide(&state.fields.stage, !progress);
        hide(&state.fields.update, !settings);
        hide(&state.fields.invite, !settings);
        hide(&state.fields.remove, !settings);
        hide(&state.fields.devices, !settings);
        hide(&state.fields.server, !settings);
        for label in &state.fields.form_labels {
            hide(label, !form);
        }
        hide(&state.fields.heading, !form);
        hide(&state.fields.subheading, !form);
        let install_title = match state.intent {
            Intent::Manage => tr("Manage devices…", "Управление устройствами…"),
            Intent::Install => tr("Install server", "Установить сервер"),
            Intent::Update => tr("Update server", "Обновить сервер"),
            Intent::Invite => tr("Invite a device", "Пригласить устройство"),
            Intent::Remove => tr("Remove server now", "Удалить сервер сейчас"),
        };
        state.fields.install.setTitle(&ns(install_title));
        state
            .fields
            .password_button
            .setTitle(&ns(tr("Password", "Пароль")));
        state
            .fields
            .key_button
            .setTitle(&ns(tr("SSH key", "Ключ SSH")));
        state
            .fields
            .remove
            .setTitle(&ns(tr("Remove server", "Удалить сервер")));
        state.fields.tcp_only.setTitle(&ns(if state.tcp_only {
            tr("☑ TCP only (no QUIC)", "☑ Только TCP (без QUIC)")
        } else {
            tr("☐ TCP only (no QUIC)", "☐ Только TCP (без QUIC)")
        }));
        layout_frames(mtm, &state.fields, password, carriers);
        if state.phase == Phase::Error {
            state
                .fields
                .status
                .setTextColor(Some(&color(mtm, 0x00EF_4444)));
        } else {
            state
                .fields
                .status
                .setTextColor(Some(&color(mtm, 0x002D_D4BF)));
        }
        let editable = form && !BUSY.with(Cell::get);
        state.fields.host.setEditable(editable);
        state.fields.port.setEditable(editable);
        state.fields.user.setEditable(editable);
        state.fields.password.setEditable(editable);
        state.fields.key.setEditable(editable);
        state.fields.passphrase.setEditable(editable);
    });
}

fn wipe_fields() {
    UI.with(|ui| {
        let binding = ui.borrow();
        let Some(state) = binding.as_ref() else {
            return;
        };
        let empty = ns("");
        state.fields.password.setStringValue(&empty);
        state.fields.key.setStringValue(&empty);
        state.fields.passphrase.setStringValue(&empty);
        discard_undo(&state.fields.password);
        discard_undo(&state.fields.key);
        discard_undo(&state.fields.passphrase);
        discard_undo(&state.fields.window);
    });
}

fn set_status(text: &str) {
    UI.with(|ui| {
        if let Some(state) = ui.borrow().as_ref() {
            state.fields.status.setStringValue(&ns(text));
        }
    });
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "AegisOwnServerController"]
    struct OwnServerController;

    unsafe impl NSObjectProtocol for OwnServerController {}

    impl OwnServerController {
        #[unsafe(method(authPassword:))]
        fn auth_password(&self, _sender: Option<&AnyObject>) {
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.auth = AuthMode::Password;
                    state.fields.key.setStringValue(&ns(""));
                    state.fields.passphrase.setStringValue(&ns(""));
                }
            });
            apply(self.mtm());
        }

        #[unsafe(method(authKey:))]
        fn auth_key(&self, _sender: Option<&AnyObject>) {
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.auth = AuthMode::Key;
                    state.fields.password.setStringValue(&ns(""));
                }
            });
            apply(self.mtm());
        }

        #[unsafe(method(toggleTcpOnly:))]
        fn toggle_tcp_only(&self, _sender: Option<&AnyObject>) {
            if BUSY.with(Cell::get) {
                return;
            }
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.tcp_only = !state.tcp_only;
                }
            });
            apply(self.mtm());
        }

        #[unsafe(method(chooseKey:))]
        fn choose_key(&self, _sender: Option<&AnyObject>) {
            let Some(path) = pick_file(self.mtm()) else {
                return;
            };
            let mut bytes = fs::read(&path).unwrap_or_default();
            if bytes.is_empty() || bytes.len() > 256 * 1024 || bytes.contains(&0) {
                bytes.zeroize();
                set_status(tr("The private key could not be read.", "Файл ключа не читается."));
                apply(self.mtm());
                return;
            }
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(err) => {
                    let mut owned = err.into_bytes();
                    owned.zeroize();
                    set_status(tr("The private key could not be read.", "Файл ключа не читается."));
                    apply(self.mtm());
                    return;
                }
            };
            if text.is_empty() {
                set_status(tr("The private key could not be read.", "Файл ключа не читается."));
                apply(self.mtm());
                return;
            }
            UI.with(|ui| {
                if let Some(state) = ui.borrow().as_ref() {
                    state.fields.key.setStringValue(&ns(&text));
                }
            });
            let mut text = text;
            text.zeroize();
        }

        #[unsafe(method(install:))]
        fn install(&self, _sender: Option<&AnyObject>) {
            if UI.with(|ui| ui.borrow().as_ref().is_some_and(|s| s.intent == Intent::Manage)) {
                owner_lifecycle::start(self.mtm());
                return;
            }
            let remove = UI.with(|ui| {
                ui.borrow()
                    .as_ref()
                    .is_some_and(|state| state.intent == Intent::Remove)
            });
            if remove {
                start_remove(self.mtm());
            } else {
                start_install(self.mtm());
            }
        }

        #[unsafe(method(acceptHost:))]
        fn accept_host(&self, _sender: Option<&AnyObject>) {
            reply_host(true);
        }

        #[unsafe(method(rejectHost:))]
        fn reject_host(&self, _sender: Option<&AnyObject>) {
            reply_host(false);
            wipe_fields();
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.phase = if state.installed { Phase::Settings } else { Phase::Form };
                }
            });
            set_status(tr(
                "Connection cancelled: the server key was not confirmed.",
                "Подключение отменено: ключ сервера не подтверждён.",
            ));
            apply(self.mtm());
        }

        #[unsafe(method(updateServer:))]
        fn update_server(&self, _sender: Option<&AnyObject>) {
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.intent = Intent::Update;
                    state.phase = Phase::Form;
                }
            });
            apply(self.mtm());
        }

        #[unsafe(method(manageDevices:))]
        fn manage_devices(&self, _sender: Option<&AnyObject>) {
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.intent = Intent::Manage;
                    state.phase = Phase::Form;
                }
            });
            set_status(tr("Enter SSH access again; the saved host key is required.",
                "Введите доступ SSH снова; требуется сохранённый ключ сервера."));
            apply(self.mtm());
        }

        #[unsafe(method(inviteDevice:))]
        fn invite_device(&self, _sender: Option<&AnyObject>) {
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.intent = Intent::Invite;
                    state.phase = Phase::Form;
                }
            });
            apply(self.mtm());
        }

        #[unsafe(method(removeServer:))]
        fn remove_server(&self, _sender: Option<&AnyObject>) {
            // The password was wiped after the install. Removing needs the
            // SSH access again, so the first press only opens the form; its
            // button ("Remove server now") is the confirmation.
            UI.with(|ui| {
                if let Some(state) = ui.borrow_mut().as_mut() {
                    state.intent = Intent::Remove;
                    state.phase = Phase::Form;
                }
            });
            set_status(tr(
                "Enter the SSH access again and press Remove server now. Nothing is removed before that.",
                "Введите доступ SSH ещё раз и нажмите «Удалить сервер сейчас». До этого ничего не удаляется.",
            ));
            apply(self.mtm());
        }

        #[unsafe(method(windowWillClose:))]
        fn window_will_close(&self, _notification: Option<&AnyObject>) {
            wipe_fields();
            reply_host(false);
            BUSY.with(|busy| busy.set(false));
        }
    }
);

fn reply_host(answer: bool) {
    if let Some(sender) = ANSWER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = sender.send(answer);
    }
}

fn pick_file(mtm: MainThreadMarker) -> Option<PathBuf> {
    let panel = NSOpenPanel::openPanel(mtm);
    panel.setCanChooseFiles(true);
    panel.setCanChooseDirectories(false);
    panel.setAllowsMultipleSelection(false);
    panel.setMessage(Some(&ns(tr(
        "Choose the private key file. It stays in memory only.",
        "Выберите файл приватного ключа. Он останется только в памяти.",
    ))));
    if panel.runModal() != MODAL_RESPONSE_OK {
        return None;
    }
    let path = panel.URL()?.path()?.to_string();
    Some(PathBuf::from(path)).filter(|path| path.is_absolute())
}

fn start_install(mtm: MainThreadMarker) {
    if BUSY.with(Cell::get) {
        return;
    }
    let snapshot = UI.with(|ui| {
        let state = ui.borrow();
        let state = state.as_ref()?;
        let host = state.fields.host.stringValue().to_string();
        let port = state.fields.port.stringValue().to_string();
        let user = state.fields.user.stringValue().to_string();
        let password = Secret(state.fields.password.stringValue().to_string());
        let key = Secret(state.fields.key.stringValue().to_string());
        let passphrase = Secret(state.fields.passphrase.stringValue().to_string());
        Some((
            host,
            port,
            user,
            password,
            key,
            passphrase,
            state.auth,
            state.intent,
            state.saved_fingerprint.clone(),
            state.tcp_only,
        ))
    });
    let Some((host, port, user, password, key, passphrase, auth, intent, saved, tcp_only)) =
        snapshot
    else {
        return;
    };
    wipe_fields();
    let device_name = if matches!(intent, Intent::Install | Intent::Invite) {
        let Some(name) = owner_lifecycle::prompt_name(mtm) else {
            return;
        };
        Some(name)
    } else {
        None
    };
    if host.trim().is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
    {
        show_code(mtm, "empty_host");
        return;
    }
    BUSY.with(|busy| busy.set(true));
    UI.with(|ui| {
        if let Some(state) = ui.borrow_mut().as_mut() {
            state.phase = Phase::Progress;
            state
                .fields
                .stage
                .setStringValue(&ns(&format!("{}\n1 / 5", tr("Connecting", "Подключаемся"))));
        }
    });
    apply(mtm);
    let lang = if tr("Connecting", "Подключаемся") == "Подключаемся" {
        "ru"
    } else {
        "en"
    };
    std::thread::Builder::new()
        .name("aegis-own-server".into())
        .spawn(move || {
            install_worker(InstallJob {
                device_name,
                host,
                port_text: port,
                user,
                password,
                key,
                passphrase,
                auth,
                intent,
                saved,
                tcp_only,
                lang,
            })
        })
        .ok();
}

fn start_remove(_mtm: MainThreadMarker) {
    if BUSY.with(Cell::get) {
        return;
    }
    let snapshot = UI.with(|ui| {
        let state = ui.borrow();
        let state = state.as_ref()?;
        Some((
            if state.saved_host.is_empty() {
                state.fields.host.stringValue().to_string()
            } else {
                state.saved_host.clone()
            },
            if state.saved_port == 0 {
                22
            } else {
                state.saved_port
            },
            if state.saved_user.is_empty() {
                state.fields.user.stringValue().to_string()
            } else {
                state.saved_user.clone()
            },
            Secret(state.fields.password.stringValue().to_string()),
            Secret(state.fields.key.stringValue().to_string()),
            Secret(state.fields.passphrase.stringValue().to_string()),
            state.auth,
            state.saved_fingerprint.clone(),
        ))
    });
    wipe_fields();
    let Some((host, port, user, password, key, passphrase, auth, saved)) = snapshot else {
        return;
    };
    BUSY.with(|busy| busy.set(true));
    let lang = if tr("Connecting", "Подключаемся") == "Подключаемся" {
        "ru"
    } else {
        "en"
    };
    std::thread::Builder::new()
        .name("aegis-own-server".into())
        .spawn(move || {
            remove_worker(RemoveJob {
                host,
                port,
                user,
                password,
                key,
                passphrase,
                auth,
                saved,
                lang,
            })
        })
        .ok();
}

fn show_code(mtm: MainThreadMarker, code: &str) {
    let text = match code {
        "empty_host" => tr("Enter the server address.", "Укажите адрес сервера."),
        "bad_port" => tr(
            "Use a port from 1 to 65535. The SSH, protection, and device ports must differ.",
            "Порт — число от 1 до 65535. Порты SSH, защиты и подключения устройств должны различаться.",
        ),
        "auth_missing" => tr(
            "A password or a private key is required.",
            "Нужен пароль или приватный ключ.",
        ),
        "library_missing" => tr(
            "The provision library is not next to the app.",
            "Рядом с приложением нет библиотеки установки.",
        ),
        _ => tr(
            "The installer on the server stopped.",
            "Установщик на сервере остановился.",
        ),
    };
    UI.with(|ui| {
        if let Some(state) = ui.borrow_mut().as_mut() {
            state.phase = Phase::Error;
        }
    });
    set_status(text);
    BUSY.with(|busy| busy.set(false));
    apply(mtm);
    eprintln!("own_server_failed {code}");
}

struct InstallJob {
    device_name: Option<String>,
    host: String,
    port_text: String,
    user: String,
    password: Secret,
    key: Secret,
    passphrase: Secret,
    auth: AuthMode,
    intent: Intent,
    saved: Option<String>,
    /// «Только TCP» was on when the install form was sent.
    tcp_only: bool,
    lang: &'static str,
}

struct RemoveJob {
    host: String,
    port: u16,
    user: String,
    password: Secret,
    key: Secret,
    passphrase: Secret,
    auth: AuthMode,
    saved: Option<String>,
    lang: &'static str,
}

fn install_worker(job: InstallJob) {
    let outcome = run_install(&job);
    DispatchQueue::main().exec_async(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        BUSY.with(|busy| busy.set(false));
        match outcome {
            Ok(mut done) => {
                if done.commit_applied {
                    if let Some(previous) = marker().filter(|previous| {
                        previous.host == job.host.trim()
                            && previous.port == done.port
                            && previous.user == job.user.trim()
                    }) {
                        done.device_id = previous.device_id;
                    }
                }
                let invite = done.invite.take();
                let device_id = done.device_id.clone();
                save_marker(&installed_marker(&job.host, &job.user, &done));
                UI.with(|ui| {
                    if let Some(state) = ui.borrow_mut().as_mut() {
                        state.installed = true;
                        state.phase = Phase::Settings;
                        state.intent = Intent::Install;
                        state.saved_host = job.host;
                        state.saved_port = done.port;
                        state.saved_user = job.user;
                        state.saved_fingerprint = done.fingerprint;
                        state.device_id = done.device_id;
                    }
                });
                apply(mtm);
                let status_line = if done.commit_applied {
                    tr(
                        "The server is installed, but the invitation could not be returned. Choose Invite a device; do not reinstall.",
                        "Сервер установлен, но приглашение получить не удалось. Выберите «Пригласить устройство»; переустановка не нужна.",
                    )
                    .to_owned()
                } else {
                    hand_over_invite(mtm, job.intent, invite, &device_id)
                };
                set_status(&status_line);
                apply(mtm);
            }
            Err(code) => show_code_text(mtm, &code.0, &code.1),
        }
    });
}

fn remove_worker(job: RemoveJob) {
    let outcome = run_remove(&job);
    DispatchQueue::main().exec_async(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        BUSY.with(|busy| busy.set(false));
        match outcome {
            Ok(warnings) => {
                forget_marker();
                UI.with(|ui| {
                    if let Some(state) = ui.borrow_mut().as_mut() {
                        state.installed = false;
                        state.phase = Phase::Form;
                        state.saved_fingerprint = None;
                        state.device_id.clear();
                        state.intent = Intent::Install;
                    }
                });
                set_status(tr("The server was removed.", "Сервер удалён."));
                apply(mtm);
                // The status field is only two lines high. An explicit alert
                // keeps cleanup warnings visible instead of clipping them.
                if !warnings.is_empty() {
                    let alert = NSAlert::new(mtm);
                    alert.setAlertStyle(ALERT_STYLE_INFORMATIONAL);
                    alert.setMessageText(&ns(tr(
                        "Server removed: firewall warnings",
                        "Сервер удалён: предупреждения межсетевого экрана",
                    )));
                    alert.setInformativeText(&ns(&warnings.join("\n\n")));
                    let _ = alert.addButtonWithTitle(&ns("OK"));
                    let _ = alert.runModal();
                }
            }
            Err(code) => show_code_text(mtm, &code.0, &code.1),
        }
    });
}

#[derive(Debug)]
struct Done {
    port: u16,
    fingerprint: Option<String>,
    device_id: String,
    commit_applied: bool,
    /// The returned invitation as an `.aegis-invite`, or why it was not
    /// admitted. `None` when the run returned no invitation.
    invite: Option<Result<InviteBytes, &'static str>>,
}

#[derive(Debug)]
struct Coded(String, String);

/// Only `commit_applied` means this run installed the server. The installer
/// raises it solely after its own commit journal step. `state_recovery_failed`
/// (an earlier update's state could not be written back), `busy` (another run
/// holds the server lock), `run_superseded` (another client claimed the server
/// between this run's materials and commit), `commit_timeout` (the commit may
/// still be finishing on the server) and every other code are ordinary
/// errors: the FFI text is shown and no installed marker is saved.
fn install_failure_result(
    error: Coded,
    port: u16,
    fingerprint: Option<String>,
) -> Result<Done, Coded> {
    if error.0 != "commit_applied" {
        return Err(error);
    }
    Ok(Done {
        port,
        fingerprint,
        device_id: String::new(),
        commit_applied: true,
        invite: None,
    })
}

fn removal_warnings(result: &serde_json::Value) -> Vec<String> {
    result
        .get("warnings")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str())
        .map(str::to_owned)
        .collect()
}

fn show_code_text(mtm: MainThreadMarker, code: &str, text: &str) {
    UI.with(|ui| {
        if let Some(state) = ui.borrow_mut().as_mut() {
            state.phase = Phase::Error;
        }
    });
    set_status(text);
    BUSY.with(|busy| busy.set(false));
    apply(mtm);
    eprintln!("own_server_failed {code}");
}

/// The `carriers` of the install request. Only the install form asks: off,
/// nothing is sent (a new server offers enrolled QUIC, and an AEGIS already
/// there keeps its profile on update); on, a TCP-only server. Update,
/// invite and remove never change what the server offers.
fn request_carriers(intent: Intent, tcp_only: bool) -> Option<&'static str> {
    (intent == Intent::Install && tcp_only).then_some("tcp-only")
}

fn run_install(job: &InstallJob) -> Result<Done, Coded> {
    let host = job.host.as_str();
    let port_text = job.port_text.as_str();
    let user = job.user.as_str();
    let password = &job.password;
    let key = &job.key;
    let passphrase = &job.passphrase;
    let auth = job.auth;
    let intent = job.intent;
    let saved = job.saved.as_deref();
    let lang = job.lang;
    let Some(library) = library() else {
        return Err(Coded(
            "library_missing".into(),
            tr(
                "The provision library is not next to the app.",
                "Рядом с приложением нет библиотеки установки.",
            )
            .into(),
        ));
    };
    let port: u16 = if port_text.trim().is_empty() {
        22
    } else {
        port_text.trim().parse().unwrap_or(0)
    };
    let (packages, pubkey) =
        load_material().map_err(|_| Coded("package_invalid".into(), package_text()))?;
    let existing = match intent {
        // Remove never reaches an install; the form's button removes.
        Intent::Install | Intent::Remove | Intent::Manage => "ask",
        Intent::Update => "update",
        Intent::Invite => "reuse",
    };
    let invite_only = matches!(intent, Intent::Invite);
    let mut request = serde_json::json!({
        "host": host.trim(),
        "port": port,
        "user": user.trim(),
        "lang": lang,
        "existing": existing,
        "invite_only": invite_only,
        "device_name": job.device_name,
        "fingerprint": saved,
    });
    if let Some(carriers) = request_carriers(intent, job.tcp_only) {
        request["carriers"] = carriers.into();
    }
    let request = CString::new(request.to_string()).map_err(|_| {
        Coded(
            "internal".into(),
            tr("Internal installer error.", "Внутренняя ошибка установки.").into(),
        )
    })?;
    let password_buf = match auth {
        AuthMode::Password => ZBuf::from_secret(password),
        AuthMode::Key => None,
    };
    let key_buf = match auth {
        AuthMode::Key => ZBuf::from_secret(key),
        AuthMode::Password => None,
    };
    let pass_buf = if passphrase.0.is_empty() {
        None
    } else {
        ZBuf::from_secret(passphrase)
    };
    if packages.is_empty() || packages.len() > 2 {
        return Err(Coded("package_invalid".into(), package_text()));
    }
    let mut rows = [ProvisionPackage {
        bytes: ptr::null(),
        len: 0,
    }; 2];
    for (index, package) in packages.iter().enumerate() {
        rows[index] = ProvisionPackage {
            bytes: package.as_ptr(),
            len: package.len(),
        };
    }
    let mut result = ptr::null_mut();
    let mut error = ptr::null_mut();
    // The callback may run on a worker thread, but the FFI call joins it before
    // returning. Retain only an explicitly accepted key, including on commit_applied.
    let trust = Mutex::new(job.saved.clone());
    let code = unsafe {
        (library.install)(
            request.as_ptr(),
            rows.as_ptr(),
            packages.len(),
            pubkey.as_ptr(),
            password_buf.as_ref().map(ZBuf::ptr).unwrap_or(ptr::null()),
            key_buf.as_ref().map(ZBuf::ptr).unwrap_or(ptr::null()),
            pass_buf.as_ref().map(ZBuf::ptr).unwrap_or(ptr::null()),
            Some(confirm_install_host),
            Some(on_progress),
            Some(choose_existing),
            (&trust as *const Mutex<Option<String>>).cast_mut().cast(),
            &mut result,
            &mut error,
        )
    };
    if code != 0 {
        let coded = read_error(library, error);
        let fingerprint = trust
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        return install_failure_result(coded, port, fingerprint);
    }
    if result.is_null() {
        return Err(Coded(
            "internal".into(),
            tr("Internal installer error.", "Внутренняя ошибка установки.").into(),
        ));
    }
    let mut text = unsafe { CStr::from_ptr(result) }
        .to_string_lossy()
        .into_owned();
    unsafe { (library.free)(result) };
    let mut parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    text.zeroize();
    let device_id = parsed
        .get("device_id")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_owned();
    let fingerprint = parsed
        .get("fingerprint")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_owned();
    let invite = invite_from_result(&parsed).map(InviteBytes);
    wipe_json(&mut parsed);
    Ok(Done {
        port,
        fingerprint: (!fingerprint.is_empty()).then_some(fingerprint),
        device_id,
        commit_applied: false,
        invite: Some(invite),
    })
}

/// The `.aegis-invite` bytes for the device the install result names: its
/// profile and CA (the outer, inner and device CA are the one CA the server
/// issued, as `aegis_provision::write_outcome` writes them) and its
/// invitation. Admitted exactly as a file the person chose would be.
fn invite_from_result(parsed: &serde_json::Value) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let text = |key: &str| {
        parsed
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or("")
    };
    let profile =
        base64_standard_decode(text("profile_b64")).ok_or("invite_bundle_member_invalid")?;
    let ca = base64_standard_decode(text("ca_pem_b64")).ok_or("invite_bundle_member_invalid")?;
    let token = Zeroizing::new(text("invitation").to_owned());
    let package = InvitePackage::new(
        text("device_id"),
        [profile, ca.clone(), ca.clone(), ca],
        token,
    )?;
    Ok(package.encode())
}

/// An unspent invitation. `Debug` never shows it.
struct InviteBytes(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for InviteBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InviteBytes(<redacted>)")
    }
}

/// Write an invitation package once, mode 0600, never over an existing
/// file. `private` creates the directory and keeps it 0700; a directory of
/// the person's own (Downloads) is used as it is.
fn save_invite(
    bytes: &[u8],
    directory: &Path,
    stem: &str,
    private: bool,
) -> std::io::Result<PathBuf> {
    if private {
        fs::create_dir_all(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    }
    for attempt in 0..100 {
        let name = if attempt == 0 {
            format!("{stem}.aegis-invite")
        } else {
            format!("{stem}-{attempt}.aegis-invite")
        };
        let path = directory.join(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&path);
                    return Err(error);
                }
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::ErrorKind::AlreadyExists.into())
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// What a successful run does with the invitation it returned. An install
/// joins this Mac through the menu's join flow; the file stays private
/// until that join commits. "Invite a device" saves the file in Downloads
/// for another device and says where. An update needs none: its
/// invitation is dropped and zeroed. Returns the two-line status.
fn hand_over_invite(
    mtm: MainThreadMarker,
    intent: Intent,
    invite: Option<Result<InviteBytes, &'static str>>,
    device_id: &str,
) -> String {
    let installed = format!(
        "{}\n{}",
        tr("The server is installed.", "Сервер установлен."),
        device_id
    );
    let Some(home) = home() else {
        return installed;
    };
    match (intent, invite) {
        (Intent::Update | Intent::Remove | Intent::Manage, _) | (_, None) => installed,
        (_, Some(Err(code))) => format!(
            "{}\n{code}",
            tr(
                "The server is installed, but its invitation does not fit this app.",
                "Сервер установлен, но его приглашение не подходит этому приложению.",
            )
        ),
        (Intent::Invite, Some(Ok(bytes))) => {
            let downloads = home.join("Downloads");
            let directory = if downloads.is_dir() { downloads } else { home };
            match save_invite(&bytes.0, &directory, &format!("AEGIS-{device_id}"), false) {
                Ok(path) => {
                    let alert = NSAlert::new(mtm);
                    alert.setAlertStyle(ALERT_STYLE_INFORMATIONAL);
                    alert.setMessageText(&ns(tr("Invitation saved", "Приглашение сохранено")));
                    alert.setInformativeText(&ns(&format!(
                        "{}\n\n{}",
                        path.display(),
                        tr(
                            "Send this file only to the device you invite. It works once. On a Mac, open AEGIS and choose Join with Invitation…",
                            "Отправьте этот файл только тому устройству, которое приглашаете. Он действует один раз. На Mac откройте AEGIS и выберите «Присоединиться по приглашению…».",
                        )
                    )));
                    let _ = alert.addButtonWithTitle(&ns("OK"));
                    let _ = alert.runModal();
                    format!(
                        "{}\n{device_id}",
                        tr(
                            "The invitation is in Downloads.",
                            "Приглашение лежит в «Загрузках»."
                        )
                    )
                }
                Err(_) => tr(
                    "The invitation could not be saved. Choose Invite a device again.",
                    "Приглашение сохранить не удалось. Выберите «Пригласить устройство» ещё раз.",
                )
                .to_owned(),
            }
        }
        (Intent::Install, Some(Ok(bytes))) => {
            let directory = home.join("Library/Application Support/AEGIS/own-server");
            match save_invite(&bytes.0, &directory, device_id, true) {
                Ok(path) => {
                    super::menu_app::join_own_server(mtm, path);
                    format!(
                        "{}\n{device_id}",
                        tr(
                            "The server is installed. This Mac is joining it.",
                            "Сервер установлен. Этот Mac присоединяется к нему.",
                        )
                    )
                }
                Err(_) => tr(
                    "The server is installed. Choose Invite a device to join this Mac.",
                    "Сервер установлен. Чтобы подключить этот Mac, выберите «Пригласить устройство».",
                )
                .to_owned(),
            }
        }
    }
}

fn run_remove(job: &RemoveJob) -> Result<Vec<String>, Coded> {
    let host = job.host.as_str();
    let port = job.port;
    let user = job.user.as_str();
    let password = &job.password;
    let key = &job.key;
    let passphrase = &job.passphrase;
    let auth = job.auth;
    let saved = job.saved.as_deref();
    let lang = job.lang;
    let Some(library) = library() else {
        return Err(Coded(
            "library_missing".into(),
            tr(
                "The provision library is not next to the app.",
                "Рядом с приложением нет библиотеки установки.",
            )
            .into(),
        ));
    };
    let request = serde_json::json!({
        "host": host.trim(),
        "port": port,
        "user": user.trim(),
        "lang": lang,
        "confirm_remove": true,
        "fingerprint": saved,
    });
    let request = CString::new(request.to_string()).map_err(|_| {
        Coded(
            "internal".into(),
            tr("Internal installer error.", "Внутренняя ошибка установки.").into(),
        )
    })?;
    let password_buf = match auth {
        AuthMode::Password => ZBuf::from_secret(password),
        AuthMode::Key => None,
    };
    let key_buf = match auth {
        AuthMode::Key => ZBuf::from_secret(key),
        AuthMode::Password => None,
    };
    let pass_buf = if passphrase.0.is_empty() {
        None
    } else {
        ZBuf::from_secret(passphrase)
    };
    let mut result = ptr::null_mut();
    let mut error = ptr::null_mut();
    let code = unsafe {
        (library.remove)(
            request.as_ptr(),
            password_buf.as_ref().map(ZBuf::ptr).unwrap_or(ptr::null()),
            key_buf.as_ref().map(ZBuf::ptr).unwrap_or(ptr::null()),
            pass_buf.as_ref().map(ZBuf::ptr).unwrap_or(ptr::null()),
            Some(confirm_host),
            ptr::null_mut(),
            &mut result,
            &mut error,
        )
    };
    if code != 0 {
        return Err(read_error(library, error));
    }
    if result.is_null() {
        return Err(Coded(
            "internal".into(),
            tr("Internal installer error.", "Внутренняя ошибка установки.").into(),
        ));
    }
    let text = unsafe { CStr::from_ptr(result) }
        .to_string_lossy()
        .into_owned();
    unsafe { (library.free)(result) };
    let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|_| {
        Coded(
            "internal".into(),
            tr("Internal installer error.", "Внутренняя ошибка установки.").into(),
        )
    })?;
    Ok(removal_warnings(&parsed))
}

fn read_error(library: &Library, error: *mut c_char) -> Coded {
    if error.is_null() {
        return Coded(
            "internal".into(),
            tr("Internal installer error.", "Внутренняя ошибка установки.").into(),
        );
    }
    let mut text = unsafe { CStr::from_ptr(error) }
        .to_string_lossy()
        .into_owned();
    unsafe { (library.free)(error) };
    let mut parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    text.zeroize();
    let code = parsed
        .get("code")
        .and_then(|value| value.as_str())
        .unwrap_or("internal")
        .to_owned();
    let message = parsed
        .get("text")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_owned();
    wipe_json(&mut parsed);
    let message = if message.is_empty() {
        tr(
            "The installer on the server stopped.",
            "Установщик на сервере остановился.",
        )
        .into()
    } else {
        message
    };
    Coded(code, message)
}

fn wipe_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                wipe_json(item);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                wipe_json(item);
            }
        }
        _ => {}
    }
}

fn package_text() -> String {
    tr(
        "The server package is not in the app.",
        "В приложении нет пакета сервера.",
    )
    .into()
}

extern "C" fn confirm_install_host(fingerprint: *const c_char, user: *mut c_void) -> i32 {
    let accepted = confirm_host(fingerprint, ptr::null_mut());
    if accepted != 0 && !user.is_null() {
        // Only run_install supplies this callback and keeps the mutex alive
        // until every callback has returned.
        let trust = unsafe { &*user.cast::<Mutex<Option<String>>>() };
        let text = unsafe { CStr::from_ptr(fingerprint) }
            .to_string_lossy()
            .into_owned();
        *trust
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(text);
    }
    accepted
}

extern "C" fn confirm_host(fingerprint: *const c_char, _user: *mut c_void) -> i32 {
    if fingerprint.is_null() {
        return 0;
    }
    let Ok(text) = unsafe { CStr::from_ptr(fingerprint) }.to_str() else {
        return 0;
    };
    let host_fingerprint = text.to_owned();
    let (tx, rx) = mpsc::channel();
    DispatchQueue::main().exec_async(move || {
        let displayed = UI.with(|ui| {
            let mut shown = String::new();
            if let Some(state) = ui.borrow_mut().as_mut() {
                state
                    .fields
                    .fingerprint
                    .setStringValue(&ns(&host_fingerprint));
                shown = state.fields.fingerprint.stringValue().to_string();
            }
            shown
        });
        // The field is what the operator will read. It has to be the full
        // key the host presented, not a prefix and not this string compared
        // with itself before the field is filled.
        if !confirmation_shows_full_fingerprint(&host_fingerprint, &displayed) {
            let _ = tx.send(false);
            return;
        }
        UI.with(|ui| {
            if let Some(state) = ui.borrow_mut().as_mut() {
                state.phase = Phase::Fingerprint;
            }
        });
        if let Some(mtm) = MainThreadMarker::new() {
            apply(mtm);
        }
        *ANSWER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tx);
    });
    if rx.recv().unwrap_or(false) {
        1
    } else {
        0
    }
}

extern "C" fn on_progress(
    stage: i32,
    _code: *const c_char,
    text: *const c_char,
    _user: *mut c_void,
) {
    let title = if text.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    };
    let index = (stage + 1).clamp(1, 5);
    DispatchQueue::main().exec_async(move || {
        UI.with(|ui| {
            if let Some(state) = ui.borrow_mut().as_mut() {
                state.phase = Phase::Progress;
                state
                    .fields
                    .stage
                    .setStringValue(&ns(&format!("{title}\n{index} / 5")));
            }
        });
        if let Some(mtm) = MainThreadMarker::new() {
            apply(mtm);
        }
    });
}

extern "C" fn choose_existing(_kind: *const c_char, _user: *mut c_void) -> i32 {
    let (tx, rx) = mpsc::channel();
    DispatchQueue::main().exec_async(move || {
        let choice = {
            let Some(mtm) = MainThreadMarker::new() else {
                let _ = tx.send(0);
                return;
            };
            let alert = NSAlert::new(mtm);
            alert.setAlertStyle(ALERT_STYLE_INFORMATIONAL);
            alert.setMessageText(&ns(tr(
                "AEGIS is already installed.",
                "На сервере уже стоит AEGIS.",
            )));
            alert.setInformativeText(&ns(tr(
                "Update the program and keep the authority, or use it as it is and only issue an invitation.",
                "Обновить программу и оставить удостоверяющий центр или использовать как есть и только выпустить приглашение.",
            )));
            let _ = alert.addButtonWithTitle(&ns(tr("Update", "Обновить")));
            let _ = alert.addButtonWithTitle(&ns(tr("Use as is", "Использовать как есть")));
            let _ = alert.addButtonWithTitle(&ns(tr("Cancel", "Отмена")));
            alert.runModal() - ALERT_FIRST_BUTTON
        };
        let code = match choice {
            0 => 1,
            1 => 2,
            _ => 0,
        };
        let _ = tx.send(code);
    });
    rx.recv().unwrap_or(0)
}

fn library() -> Option<&'static Library> {
    LIB.get_or_init(load_library).as_ref()
}

fn load_library() -> Option<Library> {
    let exe = std::env::current_exe().ok()?;
    let environment = std::env::var_os("AEGIS_PROVISION_LIB").map(PathBuf::from);
    let path = select_provision_library(&exe, environment.as_deref(), |candidate| {
        signed_by_same_team(&exe, candidate)
    })
    .ok()?;
    let text = CString::new(path.as_os_str().as_bytes()).ok()?;
    let handle = unsafe { libc::dlopen(text.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return None;
    }
    let install_ptr = unsafe { libc::dlsym(handle, c"aegis_provision_install_set".as_ptr()) };
    let remove_ptr = unsafe { libc::dlsym(handle, c"aegis_provision_remove_with_result".as_ptr()) };
    let free_ptr = unsafe { libc::dlsym(handle, c"aegis_provision_string_free".as_ptr()) };
    let owner_ptr = unsafe { libc::dlsym(handle, c"aegis_provision_owner_action".as_ptr()) };
    if install_ptr.is_null() || remove_ptr.is_null() || free_ptr.is_null() || owner_ptr.is_null() {
        unsafe { libc::dlclose(handle) };
        return None;
    }
    unsafe {
        let install = std::mem::transmute::<*mut c_void, InstallFn>(install_ptr);
        let remove = std::mem::transmute::<*mut c_void, RemoveFn>(remove_ptr);
        let free = std::mem::transmute::<*mut c_void, FreeFn>(free_ptr);
        Some(Library {
            _handle: handle,
            install,
            remove,
            free,
            owner: std::mem::transmute::<*mut c_void, owner_lifecycle::OwnerFn>(owner_ptr),
        })
    }
}

fn load_material() -> Result<(Vec<Vec<u8>>, [u8; 32]), &'static str> {
    let exe = std::env::current_exe().map_err(|_| "package")?;
    let host_valid = host_signature_valid(&exe);
    let package_env = std::env::var_os("AEGIS_OWN_SERVER_PACKAGE").map(PathBuf::from);
    let key_env = std::env::var_os("AEGIS_OWN_SERVER_PUBKEY").map(PathBuf::from);
    // Both architectures. The host CPU does not choose. An environment path
    // cannot replace the files sealed in the signed app.
    let paths =
        select_server_packages(&exe, package_env.as_deref(), host_valid).map_err(|_| "package")?;
    let mut packages = Vec::with_capacity(paths.len());
    for path in paths {
        packages.push(fs::read(path).map_err(|_| "package")?);
    }
    let key_path = select_bundle_resource(&exe, key_env.as_deref(), "own-server.pub", host_valid)
        .map_err(|_| "package")?;
    let bytes = fs::read(&key_path).map_err(|_| "package")?;
    let decoded = if bytes.len() == 32 {
        bytes
    } else {
        let text = String::from_utf8_lossy(&bytes);
        hex_decode(text.trim()).map_err(|_| "package")?
    };
    let key: [u8; 32] = decoded.try_into().map_err(|_| "package")?;
    Ok((packages, key))
}

fn hex_decode(text: &str) -> Result<Vec<u8>, ()> {
    if !text.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let hi = hex_nibble(bytes[index])?;
        let lo = hex_nibble(bytes[index + 1])?;
        out.push((hi << 4) | lo);
        index += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

struct Marker {
    host: String,
    port: u16,
    user: String,
    fingerprint: Option<String>,
    device_id: String,
}

fn installed_marker(host: &str, user: &str, done: &Done) -> Marker {
    Marker {
        host: host.trim().to_owned(),
        port: done.port,
        user: user.trim().to_owned(),
        fingerprint: done.fingerprint.clone(),
        device_id: done.device_id.clone(),
    }
}

fn marker_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library/Application Support/AEGIS/own-server.json"))
}

fn marker() -> Option<Marker> {
    let path = marker_path()?;
    read_marker(&path)
}

fn read_marker(path: &Path) -> Option<Marker> {
    let text = fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    Some(Marker {
        host: value.get("host")?.as_str()?.to_owned(),
        port: value
            .get("port")?
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())?,
        user: value.get("user")?.as_str()?.to_owned(),
        fingerprint: value
            .get("fingerprint")
            .and_then(|item| item.as_str())
            .map(str::to_owned),
        device_id: value
            .get("device_id")
            .and_then(|item| item.as_str())
            .unwrap_or("")
            .to_owned(),
    })
}

fn save_marker(marker: &Marker) {
    let Some(path) = marker_path() else {
        return;
    };
    save_marker_at(&path, marker);
}

fn save_marker_at(path: &Path, marker: &Marker) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        #[cfg(unix)]
        if let Ok(meta_parent) = parent.metadata() {
            let _ = meta_parent;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let body = serde_json::json!({
        "device_id": marker.device_id,
        "fingerprint": marker.fingerprint,
        "host": marker.host,
        "port": marker.port,
        "user": marker.user,
    });
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .ok();
    if let Some(file) = file.as_mut() {
        let _ = file.write_all(body.to_string().as_bytes());
    }
}

fn forget_marker() {
    if let Some(path) = marker_path() {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod result_tests {
    use super::*;

    #[test]
    fn only_the_install_form_sends_tcp_only() {
        assert_eq!(request_carriers(Intent::Install, true), Some("tcp-only"));
        assert_eq!(request_carriers(Intent::Install, false), None);
        for intent in [Intent::Update, Intent::Invite, Intent::Remove] {
            for tcp_only in [false, true] {
                assert_eq!(request_carriers(intent, tcp_only), None);
            }
        }
    }

    #[test]
    fn committed_install_is_a_marker_worthy_success_without_an_invitation() {
        for fingerprint in [None, Some("SHA256:accepted-key".to_owned())] {
            let done = install_failure_result(
                Coded("commit_applied".into(), "response lost".into()),
                2222,
                fingerprint.clone(),
            )
            .unwrap();
            assert!(done.commit_applied);
            assert_eq!(done.port, 2222);
            assert_eq!(done.fingerprint, fingerprint);
            assert!(done.device_id.is_empty()); // Never invent an unreturned device id.
        }
        assert!(
            install_failure_result(Coded("remote_failed".into(), "failed".into()), 22, None)
                .is_err()
        );
    }

    #[test]
    fn state_recovery_and_busy_are_ordinary_errors_not_installed() {
        for code in [
            "state_recovery_failed",
            "busy",
            "run_superseded",
            "commit_timeout",
        ] {
            let error = install_failure_result(
                Coded(code.into(), "server text".into()),
                22,
                Some("SHA256:accepted-key".into()),
            )
            .unwrap_err();
            assert_eq!(error.0, code);
            assert_eq!(error.1, "server text");
        }
    }

    #[test]
    fn fresh_committed_install_marker_survives_reopening() {
        let done = install_failure_result(
            Coded("commit_applied".into(), "response lost".into()),
            2222,
            Some("SHA256:accepted-key".into()),
        )
        .unwrap();
        let directory = std::env::temp_dir().join(format!(
            "aegis-commit-marker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        let path = directory.join("own-server.json");
        save_marker_at(&path, &installed_marker(" vps.example ", " root ", &done));
        let reopened = read_marker(&path).expect("installed marker after commit_applied");
        assert_eq!(reopened.host, "vps.example");
        assert_eq!(reopened.user, "root");
        assert_eq!(reopened.port, 2222);
        assert_eq!(reopened.fingerprint, done.fingerprint);
        assert!(reopened.device_id.is_empty());
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn successful_removal_keeps_firewall_warnings_for_display() {
        assert_eq!(
            removal_warnings(&serde_json::json!({
                "removed": true, "warnings": ["no admin allow 443/tcp", 42]
            })),
            vec!["no admin allow 443/tcp"]
        );
        assert!(removal_warnings(&serde_json::json!({"removed": true, "warnings": []})).is_empty());
    }
}
