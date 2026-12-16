//! Startup and message dispatch for the notification-area app.
use super::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, GetWindowThreadProcessId,
};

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
    let watching = args.iter().any(|arg| arg == crate::tray::watch::FLAG);
    let autostarted = watching || args.iter().any(|arg| arg == autostart::FLAG);
    let Some(_instance) = sys::single_instance() else {
        if autostarted {
            return 0;
        }
        let class = wide(TRAY_CLASS);
        // SAFETY: NUL-terminated class name; posting to the running app.
        unsafe {
            let other = FindWindowW(class.as_ptr(), ptr::null());
            if !other.is_null() {
                // Windows lets only the program the person just started come
                // to the front; hand that right to the running copy, or its
                // menu would neither take keys nor close on a click aside.
                let mut process = 0;
                GetWindowThreadProcessId(other, &mut process);
                AllowSetForegroundWindow(process);
                PostMessageW(other, WM_SHOW_MENU, 0, 0);
            }
        }
        return 0;
    };
    sys::init_controls();
    // SAFETY: this module's handle.
    let instance = unsafe { GetModuleHandleW(ptr::null()) };
    if !register_class(instance, TRAY_CLASS, Some(tray_proc))
        || !register_class(instance, dialog::CLASS, Some(dialog::window_proc))
        || !register_class(
            instance,
            result_window::CLASS,
            Some(result_window::window_proc),
        )
    {
        return 1;
    }
    let taskbar = wide("TaskbarCreated");
    // SAFETY: NUL-terminated message name.
    TASKBAR_CREATED.with(|cell| cell.set(unsafe { RegisterWindowMessageW(taskbar.as_ptr()) }));
    let class = wide(TRAY_CLASS);
    let title = wide("Frivane");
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
        view: status::classify(&Probe::Failed, None, status::Start::Other, None),
        suspected: false,
        root: None,
        job: None,
        autostart: false,
        history: History::default(),
        icon: ptr::null_mut(),
        drawn: None,
        dialog: None,
        install_events: None,
        install_running: false,
        done: Arc::new(Mutex::new(VecDeque::new())),
    };
    APP.with(|cell| *cell.borrow_mut() = Some(app));
    // The first reading comes before the icon, so it never starts as an
    // error nobody measured.
    deliver(Input::Timer);
    // Frivane was removed from another account since this person signed in.
    // Its autostart would only show an empty icon at every sign-in.
    let gone = with_app(|app| app.autostart && app.view.reason == Reason::NotInstalled);
    if autostarted && gone == Some(true) && autostart_off() {
        return 0;
    }
    let wanted = with_app(|app| {
        let installed = match app.view.reason {
            Reason::NotInstalled => Some(false),
            Reason::QueryFailed => None,
            _ => Some(true),
        };
        crate::tray::watch::duty(installed, app.autostart)
    });
    if watching && wanted != Some(crate::tray::watch::Duty::Show) {
        watch::forget();
        return 0;
    }
    // A start by the task writes it again too: the task ends a day after it
    // was last written.
    with_app(|app| {
        if let Some(program) = app.exe.clone().filter(|_| app.autostart) {
            watch::keep(program);
        }
    });
    with_app(App::add_icon);
    // SAFETY: our window; WM_TIMER drives `refresh`.
    unsafe {
        SetTimer(hwnd, TIMER_STATUS, STATUS_EVERY_MS, None);
    }
    if !autostarted {
        with_app(|app| {
            app.balloon(
                tr(
                    "Frivane is in the notification area",
                    "Frivane — в области уведомлений",
                ),
                tr(
                    "Click the Frivane icon for the menu.",
                    "Нажмите на значок Frivane, чтобы открыть меню.",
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
            if result_window::message(&message) {
                continue;
            }
            let dialog = APP.with(|cell| {
                cell.try_borrow().ok().and_then(|app| {
                    app.as_ref()
                        .and_then(|app| app.dialog.as_ref().map(|d| d.hwnd))
                })
            });
            if let Some(dialog) = dialog {
                if keyboard::message(dialog, &message) || IsDialogMessageW(dialog, &message) != 0 {
                    viewport::focus_visible(dialog);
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
    if let Some(program) = SUCCESSOR.with(|cell| cell.borrow_mut().take()) {
        // The new program shows its own icon only after this one let go.
        drop(_instance);
        let _ = std::process::Command::new(program)
            .args(["--lang", l10n::code(lang)])
            .spawn();
    }
    0
}
