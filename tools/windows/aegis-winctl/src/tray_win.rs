//! The Win32 layer of aegis-tray: a hidden window that owns the
//! notification icon, its menu, a status timer and the own-server window.
//!
//! Every message becomes an `Input` in one queue that the UI thread drains
//! (`deliver`). State lives in `APP` and is only borrowed for short,
//! non-modal steps; menus, file pickers and message boxes run outside the
//! borrow, and anything they cause waits in the queue. Worker threads (UAC
//! runs, the own-server install) never touch windows: they push a `Done`
//! and post `WM_WAKE`.

mod dialog;
mod sys;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::Read;
use std::path::PathBuf;
use std::ptr;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_provision::ProvisionError;
use serde_json::Value;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{COLOR_BTNFACE, HBRUSH};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR,
    NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_SELECT, NOTIFYICONDATAW,
    NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW, IsDialogMessageW,
    LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW,
    SetForegroundWindow, SetTimer, TrackPopupMenu, TranslateMessage, HICON, IDC_ARROW, MF_CHECKED,
    MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_NULL, WM_TIMER, WNDCLASSEXW, WNDPROC,
    WS_EX_TOOLWINDOW, WS_POPUP,
};
use zeroize::Zeroize;

use self::dialog::Dialog;
use self::sys::{wide, Kind};
use crate::own_server;
use crate::tray::command::{self, Outcome, Verb};
use crate::tray::gui_console::{self, Event, Run, Wake};
use crate::tray::icon::Tint;
use crate::tray::l10n::{self, tr, Lang};
use crate::tray::menu::{self, Action, Item, Job};
use crate::tray::report::{self, History};
use crate::tray::screen::{self, Button, Command, Device, Phase, Screen};
use crate::tray::status::{self, Probe, Status, View};
use crate::tray::{autostart, form, invite};

const WM_TRAY: u32 = WM_APP + 1;
mod owner_actions;
const WM_WAKE: u32 = WM_APP + 2;
/// A second aegis-tray asks the running one to show its menu.
const WM_SHOW_MENU: u32 = WM_APP + 3;
/// `NIN_SELECT | NINF_KEY`.
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;
const TIMER_STATUS: usize = 1;
const STATUS_EVERY_MS: u32 = 5000;
const TRAY_CLASS: &str = "AEGIS.Tray";
const ICON_ID: u32 = 1;

/// Everything the UI thread reacts to.
pub(crate) enum Input {
    Tray { event: u32, x: i32, y: i32 },
    ShowMenu,
    Menu(u16),
    Timer,
    Wake,
    TaskbarCreated,
    Dialog(u16),
    DialogClose,
    InvitePicked(PathBuf),
    KeyPicked(PathBuf),
}

/// What a worker thread finished.
enum Done {
    Owner(Result<Value, ProvisionError>),
    Job {
        job: Job,
        /// `Verb::code` of the command, for the log.
        action: &'static str,
        outcome: Outcome,
        staged: Option<Staged>,
    },
    Install(Result<Value, ProvisionError>),
    Enroll(Outcome),
    Service(Outcome),
}

/// An invitation written as an own-server result, waiting for enroll.
struct Staged {
    dir: PathBuf,
    device_id: String,
    source: PathBuf,
}

struct App {
    hwnd: HWND,
    lang: Lang,
    exe: Option<PathBuf>,
    exe_dir: Option<PathBuf>,
    elevated: bool,
    probe: Probe,
    blocks: Option<usize>,
    view: View,
    root: Option<PathBuf>,
    job: Option<Job>,
    autostart: bool,
    history: History,
    icon: HICON,
    tint: Option<Tint>,
    dialog: Option<Dialog>,
    install_events: Option<mpsc::Receiver<Event>>,
    install_running: bool,
    done: Arc<Mutex<VecDeque<Done>>>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    static QUEUE: RefCell<VecDeque<Input>> = const { RefCell::new(VecDeque::new()) };
    static DRAINING: Cell<bool> = const { Cell::new(false) };
    static TASKBAR_CREATED: Cell<u32> = const { Cell::new(0) };
}

fn with_app<T>(body: impl FnOnce(&mut App) -> T) -> Option<T> {
    APP.with(|cell| {
        let mut app = cell.try_borrow_mut().ok()?;
        app.as_mut().map(body)
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn post_wake(hwnd: isize) {
    // SAFETY: posting to our own window; a destroyed window ignores it.
    unsafe {
        PostMessageW(hwnd as HWND, WM_WAKE, 0, 0);
    }
}

/// Queue one input and, unless already draining, handle the queue.
pub(crate) fn deliver(input: Input) {
    QUEUE.with(|queue| queue.borrow_mut().push_back(input));
    if DRAINING.with(Cell::get) {
        return;
    }
    DRAINING.with(|draining| draining.set(true));
    while let Some(input) = QUEUE.with(|queue| queue.borrow_mut().pop_front()) {
        handle(input);
    }
    DRAINING.with(|draining| draining.set(false));
}

fn handle(input: Input) {
    match input {
        Input::Tray { event, x, y } => {
            if matches!(event, WM_CONTEXTMENU | NIN_SELECT | NIN_KEYSELECT) {
                show_menu(x, y);
            }
        }
        Input::ShowMenu => {
            let mut point = POINT { x: 0, y: 0 };
            // SAFETY: a writable POINT.
            unsafe {
                GetCursorPos(&mut point);
            }
            show_menu(point.x, point.y);
        }
        Input::Menu(id) => on_menu(id),
        Input::Timer => refresh(),
        Input::Wake => drain_workers(),
        Input::TaskbarCreated => {
            with_app(|app| {
                app.tint = None;
                app.add_icon();
            });
        }
        Input::Dialog(id) => on_dialog(id),
        Input::DialogClose => close_dialog(),
        Input::InvitePicked(path) => join(path),
        Input::KeyPicked(path) => {
            with_app(|app| {
                if let Some(dialog) = &app.dialog {
                    dialog.set_key_path(&path);
                    dialog.render();
                }
            });
        }
    }
}

fn fill(target: &mut [u16], text: &str) {
    let units: Vec<u16> = text.encode_utf16().take(target.len() - 1).collect();
    target[..units.len()].copy_from_slice(&units);
    target[units.len()] = 0;
}

impl App {
    fn menu_state(&self) -> menu::State {
        menu::State {
            view: self.view,
            job: self.job,
            root_known: self.root.is_some(),
            autostart: self.autostart,
            own_server_busy: self.install_running,
        }
    }

    fn icon_data(&self) -> NOTIFYICONDATAW {
        // SAFETY: an all-zero NOTIFYICONDATAW is its documented empty value.
        let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = self.hwnd;
        data.uID = ICON_ID;
        data
    }

    /// Icon and tooltip for the current state (new icon only on a change).
    fn update_icon(&mut self) {
        let view = menu::effective(&self.menu_state());
        let tint = view.tint();
        if self.tint != Some(tint) || self.icon.is_null() {
            let icon = sys::make_icon(tint);
            if !icon.is_null() {
                if !self.icon.is_null() {
                    // SAFETY: the previous icon, no longer shown after NIM_MODIFY.
                    unsafe {
                        DestroyIcon(self.icon);
                    }
                }
                self.icon = icon;
                self.tint = Some(tint);
            }
        }
        let mut data = self.icon_data();
        data.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.hIcon = self.icon;
        fill(&mut data.szTip, &view.tooltip());
        // SAFETY: a filled NOTIFYICONDATAW for our icon.
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

    fn add_icon(&mut self) {
        if self.icon.is_null() {
            let tint = menu::effective(&self.menu_state()).tint();
            self.icon = sys::make_icon(tint);
            self.tint = Some(tint);
        }
        let mut data = self.icon_data();
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.uCallbackMessage = WM_TRAY;
        data.hIcon = self.icon;
        fill(
            &mut data.szTip,
            &menu::effective(&self.menu_state()).tooltip(),
        );
        // SAFETY: a filled NOTIFYICONDATAW; then the version-4 callbacks.
        unsafe {
            Shell_NotifyIconW(NIM_ADD, &data);
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &data);
        }
    }

    fn remove_icon(&mut self) {
        let data = self.icon_data();
        // SAFETY: our icon id.
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &data);
        }
    }

    fn balloon(&self, title: &str, text: &str, error: bool) {
        let mut data = self.icon_data();
        data.uFlags = NIF_INFO;
        fill(&mut data.szInfoTitle, title);
        fill(&mut data.szInfo, text);
        data.dwInfoFlags = if error { NIIF_ERROR } else { NIIF_INFO };
        // SAFETY: a filled NOTIFYICONDATAW for our icon.
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

    fn service_exists(&self) -> bool {
        matches!(self.probe, Probe::Service(snapshot) if snapshot.exists)
    }

    fn client_present(&self) -> bool {
        self.exe_dir
            .as_ref()
            .is_some_and(|dir| dir.join("aegis-client.exe").is_file())
    }

    /// The kit's aegis-winctl (enroll and service install come from the kit).
    fn kit_winctl(&self) -> Option<PathBuf> {
        command::winctl_path(None, self.exe_dir.as_deref(), |path| path.is_file())
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if !self.icon.is_null() {
            // SAFETY: our icon.
            unsafe {
                DestroyIcon(self.icon);
            }
        }
    }
}

fn app_hwnd() -> HWND {
    with_app(|app| app.hwnd).unwrap_or(ptr::null_mut())
}

fn show_menu(x: i32, y: i32) {
    let Some((hwnd, entries)) = with_app(|app| (app.hwnd, menu::entries(&app.menu_state()))) else {
        return;
    };
    // SAFETY: a menu built, shown and destroyed here; texts outlive AppendMenuW.
    let chosen = unsafe {
        let popup = CreatePopupMenu();
        if popup.is_null() {
            return;
        }
        for entry in &entries {
            match entry.item {
                None => {
                    AppendMenuW(popup, MF_SEPARATOR, 0, ptr::null());
                }
                Some(item) => {
                    let mut flags = MF_STRING;
                    if !entry.enabled {
                        flags |= MF_GRAYED;
                    }
                    if entry.checked {
                        flags |= MF_CHECKED;
                    }
                    let text = wide(&entry.label);
                    AppendMenuW(popup, flags, usize::from(item.id()), text.as_ptr());
                }
            }
        }
        SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            popup,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
            x,
            y,
            0,
            hwnd,
            ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(popup);
        chosen
    };
    if chosen > 0 {
        deliver(Input::Menu(chosen as u16));
    }
}

fn on_menu(id: u16) {
    let Some(item) = Item::from_id(id) else {
        return;
    };
    let action =
        with_app(|app| menu::on_select(&app.menu_state(), item)).unwrap_or(Action::Nothing);
    match action {
        Action::Nothing => {}
        Action::Connect | Action::Disconnect => start_job(action),
        Action::PickInvitation => {
            let picked = sys::open_file(
                app_hwnd(),
                tr("Join with Invitation", "Присоединиться по приглашению"),
                &[
                    (
                        tr("AEGIS invitation", "Приглашение AEGIS"),
                        "*.aegis-invite",
                    ),
                    (tr("All files", "Все файлы"), "*.*"),
                ],
            );
            if let Some(path) = picked {
                deliver(Input::InvitePicked(path));
            }
        }
        Action::OpenOwnServer => open_own_server(),
        Action::ShareLog => share_log(),
        Action::ToggleAutostart => toggle_autostart(),
        Action::Quit { confirm } => {
            let go = !confirm
                || sys::ask(
                    app_hwnd(),
                    "AEGIS",
                    tr(
                        "Your server is still being installed. Quit anyway? The install stops where it is.",
                        "Сервер ещё устанавливается. Всё равно выйти? Установка остановится на текущем шаге.",
                    ),
                );
            if go {
                quit();
            }
        }
    }
}

/// Connect or Disconnect: the installed `aegis-winctl client connect|disconnect
/// --root`, elevated, on a worker thread.
fn start_job(action: Action) {
    let plan = with_app(|app| {
        let root = app.root.clone()?;
        let verb = match action {
            Action::Connect => Verb::Connect { root },
            Action::Disconnect => Verb::Disconnect { root },
            _ => return None,
        };
        let winctl = command::winctl_path(app.root.as_deref(), app.exe_dir.as_deref(), |path| {
            path.is_file()
        });
        app.job = menu::job_for(action);
        app.update_icon();
        Some((verb, winctl, Arc::clone(&app.done), app.hwnd as isize))
    })
    .flatten();
    let Some((verb, winctl, done, hwnd)) = plan else {
        return;
    };
    let job = match action {
        Action::Connect => Job::Connect,
        _ => Job::Disconnect,
    };
    std::thread::spawn(move || {
        let outcome = match winctl {
            Some(exe) => sys::run_elevated(&exe, &verb.args(), verb.timeout_ms()),
            None => Outcome::Missing,
        };
        if let Ok(mut queue) = done.lock() {
            queue.push_back(Done::Job {
                job,
                action: verb.code(),
                outcome,
                staged: None,
            });
        }
        post_wake(hwnd);
    });
}

fn refresh() {
    let name = status::SERVICE_NAME;
    let probe = sys::query_service(name);
    let exists = matches!(probe, Probe::Service(snapshot) if snapshot.exists);
    let root = if exists {
        sys::service_command(name).and_then(|line| command::root_from_service_command(&line))
    } else {
        None
    };
    let blocks = match probe {
        Probe::Service(snapshot) if snapshot.exists && snapshot.state_code == status::STOPPED => {
            sys::persistent_blocks()
        }
        _ => None,
    };
    let view = status::classify(&probe, blocks);
    let exe = with_app(|app| app.exe.clone()).flatten();
    let autostart = match (sys::autostart_value(), exe) {
        (Some(value), Some(exe)) => autostart::is_ours(&value, &exe),
        _ => false,
    };
    with_app(|app| {
        let was = app.view;
        app.probe = probe;
        app.root = root;
        app.blocks = blocks;
        app.view = view;
        app.autostart = autostart;
        app.update_icon();
        if let Some(dialog) = app.dialog.as_mut() {
            dialog.screen.set_service_installed(exists);
        }
        if was.status != Status::Error && view.status == Status::Error && app.job.is_none() {
            app.balloon(view.title(), view.hint(), true);
        }
    });
}

fn drain_workers() {
    // Questions and stages of the own-server install.
    while let Some(event) = with_app(|app| {
        app.install_events
            .as_ref()
            .and_then(|events| events.try_recv().ok())
    })
    .flatten()
    {
        with_app(|app| {
            if let Some(dialog) = app.dialog.as_mut() {
                dialog.screen.on_event(event);
                dialog.render();
            }
            // Without the window the event is dropped: a question is "no".
        });
    }
    while let Some(done) =
        with_app(|app| app.done.lock().ok().and_then(|mut queue| queue.pop_front())).flatten()
    {
        on_done(done);
    }
}

fn on_done(done: Done) {
    let at = now();
    match done {
        Done::Job {
            job,
            action,
            outcome,
            staged,
        } => {
            with_app(|app| {
                app.job = None;
                app.history.push(at, action, outcome.code());
                app.update_icon();
            });
            refresh();
            match (job, staged) {
                (Job::Join, Some(staged)) => join_finished(outcome, staged),
                (_, _) if !matches!(outcome, Outcome::Done | Outcome::TimedOut) => {
                    let verb = match job {
                        Job::Connect => "client connect",
                        _ => "client disconnect",
                    };
                    sys::message(
                        app_hwnd(),
                        tr("AEGIS", "AEGIS"),
                        &outcome.text(verb),
                        if outcome == Outcome::Declined {
                            Kind::Info
                        } else {
                            Kind::Error
                        },
                    );
                }
                _ => {}
            }
        }
        Done::Owner(result) => owner_actions::finished(result),
        Done::Install(result) => {
            let code = match &result {
                Ok(_) => "ok".to_owned(),
                Err(error) => error.code.as_str().to_owned(),
            };
            let program_data = sys::program_data().unwrap_or_default();
            with_app(|app| {
                app.install_running = false;
                // Only the window that started this run shows its result; a
                // window closed mid-question let go of the run.
                let attached = app.install_events.take().is_some();
                app.history.push(at, "own_server_install", code);
                if let (true, Some(dialog)) = (attached, app.dialog.as_mut()) {
                    dialog.screen.finished(result, &program_data);
                    dialog.render();
                }
            });
        }
        Done::Enroll(outcome) => {
            with_app(|app| {
                app.history.push(at, "enroll", outcome.code());
                if let Some(dialog) = app.dialog.as_mut() {
                    dialog.screen.enroll_finished(outcome);
                    dialog.render();
                }
            });
        }
        Done::Service(outcome) => {
            with_app(|app| {
                app.history.push(at, "install_service", outcome.code());
                if let Some(dialog) = app.dialog.as_mut() {
                    dialog.screen.service_install_finished(outcome);
                    dialog.render();
                }
            });
            refresh();
        }
    }
}

fn open_own_server() {
    with_app(|app| {
        if let Some(dialog) = &app.dialog {
            dialog.focus();
            return;
        }
        let screen = Screen::new(app.lang, app.client_present(), app.service_exists());
        app.dialog = Dialog::open(screen);
    });
}

fn on_dialog(id: u16) {
    if id == dialog::ID_AUTH_PASSWORD || id == dialog::ID_AUTH_KEY {
        with_app(|app| {
            if let Some(dialog) = &app.dialog {
                dialog.render();
            }
        });
        return;
    }
    if id == dialog::ID_KEY_BROWSE {
        let owner = with_app(|app| app.dialog.as_ref().map(|dialog| dialog.hwnd))
            .flatten()
            .unwrap_or(ptr::null_mut());
        let picked = sys::open_file(
            owner,
            tr("Choose key file", "Выбрать файл ключа"),
            &[(tr("All files", "Все файлы"), "*")],
        );
        if let Some(path) = picked {
            deliver(Input::KeyPicked(path));
        }
        return;
    }
    let Some(button) = Button::from_id(id) else {
        return;
    };
    let command = with_app(|app| {
        app.dialog.as_mut().map(|dialog| {
            let command = dialog.screen.on_button(button);
            dialog.render();
            command
        })
    })
    .flatten()
    .unwrap_or(Command::None);
    match command {
        Command::None => {}
        Command::StartInstall => start_install(),
        Command::StartOwner(action) => owner_actions::start(action),
        Command::ReadSudoPassword => {
            with_app(|app| {
                if let Some(dialog) = app.dialog.as_mut() {
                    let password = dialog.take_password();
                    dialog.screen.sudo_password(password);
                    dialog.render();
                }
            });
        }
        Command::StartEnroll { dir } => start_enroll(dir),
        Command::StartServiceInstall => start_service_install(),
        Command::Close => close_dialog(),
    }
}

/// Check the form, take its secrets and run `own_server::execute` on a
/// worker thread with the window as the console.
fn start_install() {
    with_app(|app| {
        if app.install_running {
            return;
        }
        let lang = app.lang;
        let Some(dialog) = app.dialog.as_mut() else {
            return;
        };
        let input = dialog.form_input();
        if !dialog.screen.submit(form::validate(&input, lang)) {
            dialog.render();
            return;
        }
        let secrets = dialog.take_secrets(input.auth);
        let mut argv = form::install_argv(&input, lang);
        let (_, name) = dialog.owner_target();
        if !name.is_empty() {
            argv.extend(["--device-name".into(), name.into()]);
        }
        dialog.render();
        let (events, received) = mpsc::channel();
        app.install_events = Some(received);
        app.install_running = true;
        let hwnd = app.hwnd as isize;
        let done = Arc::clone(&app.done);
        let exe_dir = app.exe_dir.clone();
        let elevated = app.elevated;
        let provision_lang = l10n::provision(lang);
        std::thread::spawn(move || {
            let wake: Wake = Arc::new(move || post_wake(hwnd));
            let run = Run {
                events,
                wake,
                installer: gui_console::network_installer(),
                exe_dir,
                elevated,
            };
            let result = gui_console::run_install(argv, secrets, run, provision_lang);
            if let Ok(mut queue) = done.lock() {
                queue.push_back(Done::Install(result));
            }
            post_wake(hwnd);
        });
    });
}

fn spawn_elevated(
    winctl: Option<PathBuf>,
    verb: Verb,
    done: Arc<Mutex<VecDeque<Done>>>,
    hwnd: isize,
    wrap: fn(Outcome) -> Done,
) {
    std::thread::spawn(move || {
        let outcome = match winctl {
            Some(exe) => sys::run_elevated(&exe, &verb.args(), verb.timeout_ms()),
            None => Outcome::Missing,
        };
        if let Ok(mut queue) = done.lock() {
            queue.push_back(wrap(outcome));
        }
        post_wake(hwnd);
    });
}

/// `aegis-winctl own-server enroll --dir`, elevated: the CLI's enrollment.
fn start_enroll(dir: PathBuf) {
    with_app(|app| {
        let lang = app.lang;
        let winctl = app.kit_winctl();
        let done = Arc::clone(&app.done);
        let hwnd = app.hwnd as isize;
        if let Some(dialog) = app.dialog.as_mut() {
            dialog.screen.enroll_started();
            dialog.render();
        }
        spawn_elevated(winctl, Verb::Enroll { dir, lang }, done, hwnd, Done::Enroll);
    });
}

/// `aegis-winctl client install … --service --start`, elevated, from the
/// kit this app sits in, into the first free `%ProgramData%\AEGIS-vN`.
fn start_service_install() {
    with_app(|app| {
        let kit = app.exe_dir.clone();
        let winctl = app.kit_winctl();
        let done = Arc::clone(&app.done);
        let hwnd = app.hwnd as isize;
        let Some(dialog) = app.dialog.as_mut() else {
            return;
        };
        let hash = command::normalize_sha256(&dialog.hash_text());
        let device = match &dialog.screen.phase {
            Phase::Enrolled(device) => device.clone(),
            _ => return,
        };
        if !dialog.screen.service_install_started(hash.is_some()) {
            dialog.render();
            return;
        }
        dialog.render();
        let root = sys::program_data()
            .and_then(|program_data| command::free_root(&program_data, |path| path.exists()));
        let (Some(hash), Some(kit), Some(root)) = (hash, kit, root) else {
            dialog.screen.service_install_finished(Outcome::Missing);
            dialog.render();
            return;
        };
        let verb = Verb::InstallService {
            kit,
            manifest_sha256: hash,
            config: device.profile(),
            bundle: device.bundle(),
            root,
        };
        spawn_elevated(winctl, verb, done, hwnd, Done::Service);
    });
}

fn close_dialog() {
    with_app(|app| {
        let closable = app
            .dialog
            .as_ref()
            .is_some_and(|dialog| dialog.screen.closable());
        if !closable {
            if let Some(dialog) = &app.dialog {
                dialog.focus();
            }
            return;
        }
        if let Some(dialog) = app.dialog.take() {
            dialog.close();
        }
        // A run still waiting on this window hears "no" at once.
        app.install_events = None;
    });
}

/// «Присоединиться по приглашению…»: admit the file, stage it as an
/// own-server result and run the elevated `own-server enroll` on it.
fn join(path: PathBuf) {
    let owner = app_hwnd();
    let title = tr("Joining did not start", "Присоединение не началось");
    let refuse = |code: &'static str| {
        with_app(|app| app.history.push(now(), "join", code));
        sys::message(owner, title, invite::text(code), Kind::Error);
    };
    if !invite::has_extension(&path) {
        return refuse("invite_extension_required");
    }
    let mut bytes = Vec::with_capacity(invite::MAX_PACKAGE_BYTES + 1);
    let read = std::fs::File::open(&path).and_then(|file| {
        file.take(invite::MAX_PACKAGE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
    });
    if read.is_err() {
        bytes.zeroize();
        return refuse("invite_unreadable");
    }
    let parsed = invite::parse(&bytes);
    bytes.zeroize();
    let package = match parsed {
        Ok(package) => package,
        Err(code) => return refuse(code),
    };
    let Some(base) = sys::local_app_data().map(|dir| dir.join("AEGIS-Join")) else {
        return refuse("invite_stage_failed");
    };
    let dir = match invite::stage(&package, &base, false) {
        Ok(dir) => dir,
        Err(code) => return refuse(code),
    };
    let device_id = package.device_id.clone();
    drop(package);
    with_app(|app| {
        app.job = Some(Job::Join);
        app.update_icon();
        let winctl = app.kit_winctl();
        let done = Arc::clone(&app.done);
        let hwnd = app.hwnd as isize;
        let verb = Verb::Enroll {
            dir: dir.clone(),
            lang: app.lang,
        };
        let staged = Staged {
            dir,
            device_id,
            source: path,
        };
        std::thread::spawn(move || {
            let outcome = match winctl {
                Some(exe) => sys::run_elevated(&exe, &verb.args(), verb.timeout_ms()),
                None => Outcome::Missing,
            };
            if let Ok(mut queue) = done.lock() {
                queue.push_back(Done::Job {
                    job: Job::Join,
                    action: "join",
                    outcome,
                    staged: Some(staged),
                });
            }
            post_wake(hwnd);
        });
    });
}

fn join_finished(outcome: Outcome, staged: Staged) {
    let owner = app_hwnd();
    if outcome != Outcome::Done {
        // The chosen file still holds the token for another try.
        invite::shred_staged(&staged.dir);
        sys::message(
            owner,
            tr("Joining did not finish", "Присоединение не завершено"),
            &outcome.text("own-server enroll"),
            if outcome == Outcome::Declined {
                Kind::Info
            } else {
                Kind::Error
            },
        );
        return;
    }
    let program_data = sys::program_data().unwrap_or_default();
    with_app(|app| {
        if app.dialog.is_some() {
            return;
        }
        let device = Device {
            machine_dir: screen::machine_dir(&program_data, &staged.device_id),
            result_dir: staged.dir.clone(),
        };
        let screen = Screen::joined(app.lang, device, app.service_exists());
        app.dialog = Dialog::open(screen);
    });
    let delete = sys::ask(
        owner,
        tr("You joined AEGIS", "Вы присоединились к AEGIS"),
        tr(
            "The invitation is used up. Delete the invitation file?",
            "Приглашение использовано. Удалить файл приглашения?",
        ),
    );
    if delete {
        own_server::store::shred(&staged.source);
    }
}

fn share_log() {
    let report = with_app(|app| {
        let winctl_present =
            command::winctl_path(app.root.as_deref(), app.exe_dir.as_deref(), |path| {
                path.is_file()
            })
            .is_some();
        let server_packages = app.exe_dir.as_ref().map_or(0, |dir| {
            own_server::PACKAGE_NAMES
                .iter()
                .filter(|name| dir.join(name).is_file())
                .count()
        });
        let input = report::Input {
            app_version: env!("CARGO_PKG_VERSION"),
            windows: sys::windows_version(),
            lang: l10n::code(app.lang),
            view: menu::effective(&app.menu_state()),
            service: match app.probe {
                Probe::Service(snapshot) => Some(snapshot),
                Probe::Failed => None,
            },
            persistent_blocks: app.blocks,
            elevated: app.elevated,
            autostart: app.autostart,
            root_known: app.root.is_some(),
            winctl_present,
            client_present: app.client_present(),
            server_packages,
            history: &app.history,
            generated_unix: now(),
        };
        report::render(&input)
    });
    let Some(report) = report else {
        return;
    };
    let owner = app_hwnd();
    if sys::copy_text(owner, &report) {
        sys::message(
            owner,
            tr("Log copied", "Журнал скопирован"),
            tr(
                "The AEGIS log is on the clipboard. Paste it into a message to the person who helps you. It holds state codes only: no addresses, keys or invitations.",
                "Журнал AEGIS в буфере обмена. Вставьте его в сообщение тому, кто вам помогает. В нём только коды состояния: без адресов, ключей и приглашений.",
            ),
            Kind::Info,
        );
    } else {
        sys::message(
            owner,
            tr("Log not copied", "Журнал не скопирован"),
            tr(
                "Windows did not give AEGIS the clipboard. Try again.",
                "Windows не дала AEGIS буфер обмена. Попробуйте ещё раз.",
            ),
            Kind::Error,
        );
    }
}

fn toggle_autostart() {
    let Some((on, exe)) = with_app(|app| (app.autostart, app.exe.clone())) else {
        return;
    };
    let written = if on {
        sys::set_autostart(None)
    } else {
        exe.as_deref()
            .and_then(autostart::run_value)
            .is_some_and(|value| sys::set_autostart(Some(&value)))
    };
    if written {
        with_app(|app| app.autostart = !on);
    } else {
        sys::message(
            app_hwnd(),
            "AEGIS",
            tr(
                "The autostart setting could not be changed.",
                "Не удалось изменить автозапуск.",
            ),
            Kind::Error,
        );
    }
}

fn quit() {
    with_app(|app| {
        if let Some(dialog) = app.dialog.take() {
            dialog.close();
        }
        app.remove_icon();
        // SAFETY: our window; WM_DESTROY ends the message loop.
        unsafe {
            DestroyWindow(app.hwnd);
        }
    });
}

unsafe extern "system" fn tray_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_TRAY => {
            let event = (lparam as u32) & 0xffff;
            let x = (wparam & 0xffff) as u16 as i16 as i32;
            let y = ((wparam >> 16) & 0xffff) as u16 as i16 as i32;
            deliver(Input::Tray { event, x, y });
            0
        }
        WM_WAKE => {
            deliver(Input::Wake);
            0
        }
        WM_SHOW_MENU => {
            deliver(Input::ShowMenu);
            0
        }
        WM_TIMER => {
            deliver(Input::Timer);
            0
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            0
        }
        _ if message != 0 && message == TASKBAR_CREATED.with(Cell::get) => {
            deliver(Input::TaskbarCreated);
            0
        }
        // SAFETY: default handling.
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

fn register_class(
    instance: windows_sys::Win32::Foundation::HINSTANCE,
    name: &str,
    proc: WNDPROC,
) -> bool {
    let name = wide(name);
    // SAFETY: a zeroed WNDCLASSEXW with the fields below set; the name is
    // copied by RegisterClassExW.
    unsafe {
        let mut class: WNDCLASSEXW = std::mem::zeroed();
        class.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
        class.lpfnWndProc = proc;
        class.hInstance = instance;
        class.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        class.hbrBackground = (COLOR_BTNFACE as isize + 1) as HBRUSH;
        class.lpszClassName = name.as_ptr();
        RegisterClassExW(&class) != 0
    }
}

/// Run the app; returns the process exit code.
pub(crate) fn run() -> i32 {
    // No console: a panic message would go nowhere and could quote state.
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let lang = args
        .iter()
        .position(|arg| arg == "--lang")
        .and_then(|index| args.get(index + 1))
        .and_then(|value| l10n::from_arg(value))
        .unwrap_or_else(|| l10n::from_langid(sys::ui_langid()));
    l10n::set(lang);
    let autostarted = args.iter().any(|arg| arg == autostart::FLAG);
    let Some(_instance) = sys::single_instance() else {
        let class = wide(TRAY_CLASS);
        // SAFETY: NUL-terminated class name; posting to the running app.
        unsafe {
            let other = FindWindowW(class.as_ptr(), ptr::null());
            if !other.is_null() {
                PostMessageW(other, WM_SHOW_MENU, 0, 0);
            }
        }
        return 0;
    };
    // SAFETY: this module's handle.
    let instance = unsafe { GetModuleHandleW(ptr::null()) };
    if !register_class(instance, TRAY_CLASS, Some(tray_proc))
        || !register_class(instance, dialog::CLASS, Some(dialog::window_proc))
    {
        return 1;
    }
    let taskbar = wide("TaskbarCreated");
    // SAFETY: NUL-terminated message name.
    TASKBAR_CREATED.with(|cell| cell.set(unsafe { RegisterWindowMessageW(taskbar.as_ptr()) }));
    let class = wide(TRAY_CLASS);
    let title = wide("AEGIS");
    // SAFETY: the class registered above; a hidden owner window.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class.as_ptr(),
            title.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        return 1;
    }
    let exe = std::env::current_exe().ok();
    let exe_dir = exe.as_ref().and_then(|exe| exe.parent().map(PathBuf::from));
    let app = App {
        hwnd,
        lang,
        exe,
        exe_dir,
        elevated: crate::is_elevated(),
        probe: Probe::Failed,
        blocks: None,
        view: status::classify(&Probe::Failed, None),
        root: None,
        job: None,
        autostart: false,
        history: History::default(),
        icon: ptr::null_mut(),
        tint: None,
        dialog: None,
        install_events: None,
        install_running: false,
        done: Arc::new(Mutex::new(VecDeque::new())),
    };
    APP.with(|cell| *cell.borrow_mut() = Some(app));
    with_app(App::add_icon);
    deliver(Input::Timer);
    // SAFETY: our window; WM_TIMER drives `refresh`.
    unsafe {
        SetTimer(hwnd, TIMER_STATUS, STATUS_EVERY_MS, None);
    }
    if !autostarted {
        with_app(|app| {
            app.balloon(
                tr(
                    "AEGIS is in the notification area",
                    "AEGIS — в области уведомлений",
                ),
                tr(
                    "Click the AEGIS icon for the menu.",
                    "Нажмите на значок AEGIS, чтобы открыть меню.",
                ),
                false,
            )
        });
    }
    // SAFETY: the standard message loop of this thread.
    unsafe {
        let mut message: MSG = std::mem::zeroed();
        loop {
            let got = GetMessageW(&mut message, ptr::null_mut(), 0, 0);
            if got == 0 || got == -1 {
                break;
            }
            let dialog = APP.with(|cell| {
                cell.try_borrow().ok().and_then(|app| {
                    app.as_ref()
                        .and_then(|app| app.dialog.as_ref().map(|d| d.hwnd))
                })
            });
            if let Some(dialog) = dialog {
                if IsDialogMessageW(dialog, &message) != 0 {
                    continue;
                }
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    APP.with(|cell| {
        if let Ok(mut app) = cell.try_borrow_mut() {
            if let Some(app) = app.as_mut() {
                app.remove_icon();
            }
            app.take();
        }
    });
    0
}
