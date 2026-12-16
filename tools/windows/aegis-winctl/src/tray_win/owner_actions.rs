//! Owner actions on worker threads, using the CLI's saved pin and secret console.
use super::*;

pub(super) fn start(action: &'static str) {
    let selected = with_app(|app| {
        let dialog = app.dialog.as_ref()?;
        if app.install_running {
            return None;
        }
        let (id, name) = dialog.owner_target();
        Some((id, name, dialog.hwnd as isize))
    })
    .flatten();
    let Some((id, name, owner)) = selected else {
        return;
    };
    let chosen = with_app(|app| {
        let dialog = app.dialog.as_mut()?;
        let chosen = dialog.screen.device_chosen(action, &id, &name);
        dialog.render();
        Some(chosen)
    });
    if chosen.flatten() != Some(true) {
        return;
    }
    if action == "revoke-device" && !sys::ask(owner as HWND,
        tr("Permanent revocation", "Постоянный отзыв"),
        &format!("{id}\n{}", tr("Permanently revoke this exact device, including yourself? Old invitations will not restore access.",
            "Отозвать это устройство навсегда, даже если это вы? Старые приглашения доступ не вернут."))) { return; }
    with_app(|app| {
        let Some(dialog) = app.dialog.as_mut() else {
            return;
        };
        let input = dialog.form_input();
        let lang = app.lang;
        if !dialog.screen.submit(form::validate(&input, lang)) {
            dialog.render();
            return;
        }
        let secrets = dialog.take_secrets(input.auth);
        let mut argv = form::install_argv(&input, lang);
        if action == "invite" {
            argv = form::invitation_argv(&input, lang, &name);
        } else {
            argv[2] = "manage".into();
            for arg in ["--action", action, "--device-id", &id, "--name", &name] {
                argv.push(arg.into());
            }
            if action == "revoke-device" {
                argv.push("--confirm-revoke".into());
            }
        }
        dialog.render();
        let (events, received) = mpsc::channel();
        app.install_events = Some(received);
        app.install_running = true;
        let hwnd = app.hwnd as isize;
        let done = Arc::clone(&app.done);
        let exe_dir = app.exe_dir.clone();
        let elevated = app.elevated;
        std::thread::spawn(move || {
            let wake: Wake = Arc::new(move || post_wake(hwnd));
            let run = Run {
                events,
                wake,
                installer: gui_console::network_installer(),
                exe_dir,
                elevated,
            };
            let mut result = gui_console::run_install(argv, secrets, run, l10n::provision(lang));
            if action == "invite" {
                if let Ok(value) = &mut result {
                    value["invite_export"] = true.into();
                }
            }
            if let Ok(mut queue) = done.lock() {
                queue.push_back(Done::Owner(result));
            }
            post_wake(hwnd);
        });
    });
}

pub(super) fn finished(result: Result<Value, ProvisionError>) {
    if let Ok(value) = &result {
        if value["invite_export"] == true {
            if let Some(dir) = value["dir"].as_str() {
                with_app(|app| {
                    app.install_running = false;
                    app.install_events = None;
                    if let Some(dialog) = app.dialog.as_mut() {
                        dialog.screen.invitation_ready(PathBuf::from(dir));
                        dialog.render();
                    }
                });
                return;
            }
        }
    }
    with_app(|app| {
        app.install_running = false;
        app.install_events = None;
        if let Some(dialog) = app.dialog.as_mut() {
            match &result {
                Ok(_) => dialog.screen.owner_finished(),
                Err(error) => dialog.screen.owner_failed(error),
            }
            dialog.render();
        }
    });
    if let Ok(value) = result {
        result_window::show(value["text"].as_str().unwrap_or_default());
    }
}
