//! Native owner controls; secrets are reacquired and wiped for each action.
use super::*;

pub(super) type OwnerFn = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut *mut c_char,
    *mut *mut c_char,
) -> i32;

fn prompt(mtm: MainThreadMarker, title: &str, help: &str) -> Option<String> {
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&ns(title));
    alert.setInformativeText(&ns(help));
    let field = NSTextField::initWithFrame(
        NSTextField::alloc(mtm),
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(400.0, 44.0)),
    );
    unsafe {
        let _: () = msg_send![&*alert, setAccessoryView: &*field];
    }
    let _ = alert.addButtonWithTitle(&ns(tr("Continue", "Продолжить")));
    let _ = alert.addButtonWithTitle(&ns(tr("Cancel", "Отмена")));
    if alert.runModal() != ALERT_FIRST_BUTTON {
        return None;
    }
    Some(field.stringValue().to_string())
}

pub(super) fn prompt_name(mtm: MainThreadMarker) -> Option<String> {
    let name = prompt(
        mtm,
        tr("Device name", "Имя устройства"),
        tr(
            "Name the device receiving this invitation (1–128 UTF-8 bytes).",
            "Назовите устройство, получающее приглашение (1–128 байт UTF-8).",
        ),
    )?;
    if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        set_status(tr(
            "Enter a device name. It cannot be empty or contain line breaks or invisible characters.",
            "Введите имя устройства. Пустое имя не подойдёт, переносы строк и невидимые символы тоже уберите.",
        ));
        return None;
    }
    Some(name)
}

fn select_action(mtm: MainThreadMarker) -> Option<serde_json::Value> {
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&ns(tr(
        "Devices and certificates",
        "Устройства и сертификаты",
    )));
    alert.setInformativeText(&ns(tr("List devices first to find the exact ID. Revocation is permanent, including your own device.",
        "Сначала нажмите «Список устройств» и найдите точный ID. Отзыв постоянный, в том числе для вашего устройства.")));
    for label in [
        tr("List devices", "Список устройств"),
        tr("Certificates", "Сертификаты"),
        tr("Revoke device…", "Отозвать устройство…"),
        tr("Name device…", "Назвать устройство…"),
        tr("Cancel", "Отмена"),
    ] {
        let _ = alert.addButtonWithTitle(&ns(label));
    }
    let choice = alert.runModal() - ALERT_FIRST_BUTTON;
    let mut value = serde_json::json!({"action":match choice {
        0 => "devices", 1 => "status", 2 => "revoke-device", 3 => "name-device", _ => return None }});
    if choice >= 2 {
        let id = prompt(
            mtm,
            tr("Exact device ID", "Точный ID устройства"),
            tr(
                "Copy the identifier from the device list, not its name.",
                "Скопируйте идентификатор из списка устройств, а не его имя.",
            ),
        )?;
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return None;
        }
        if choice == 2 {
            let confirm = prompt(mtm, tr("Permanent revocation", "Постоянный отзыв"),
                &format!("{id}\n{}", tr("Type this ID again to permanently revoke it. Old invitations will not restore access.",
                    "Введите этот ID ещё раз для постоянного отзыва. Старые приглашения доступ не вернут.")))?;
            if confirm != id {
                return None;
            }
            value["confirm_revoke"] = true.into();
        } else {
            value["name"] = prompt_name(mtm)?.into();
        }
        value["device_id"] = id.into();
    }
    Some(value)
}

pub(super) fn start(mtm: MainThreadMarker) {
    if BUSY.with(Cell::get) {
        return;
    }
    let Some(mut request) = select_action(mtm) else {
        return;
    };
    let snapshot = UI.with(|ui| {
        let state = ui.borrow();
        let state = state.as_ref()?;
        let pin = state.saved_fingerprint.clone()?;
        request["host"] = state.fields.host.stringValue().to_string().into();
        request["port"] = state
            .fields
            .port
            .stringValue()
            .to_string()
            .parse::<u16>()
            .unwrap_or(0)
            .into();
        request["user"] = state.fields.user.stringValue().to_string().into();
        request["fingerprint"] = pin.into();
        Some((
            Secret(state.fields.password.stringValue().to_string()),
            Secret(state.fields.key.stringValue().to_string()),
            Secret(state.fields.passphrase.stringValue().to_string()),
            state.auth,
        ))
    });
    wipe_fields();
    let Some((password, key, pass, auth)) = snapshot else {
        set_status(tr(
            "A saved SSH host key is required.",
            "Нужен сохранённый ключ SSH сервера.",
        ));
        return;
    };
    BUSY.with(|b| b.set(true));
    UI.with(|ui| {
        if let Some(s) = ui.borrow_mut().as_mut() {
            s.phase = Phase::Progress;
        }
    });
    apply(mtm);
    std::thread::spawn(move || {
        let result = invoke(request, password, key, pass, auth);
        DispatchQueue::main().exec_async(move || {
            let Some(mtm) = MainThreadMarker::new() else { return; };
            BUSY.with(|b| b.set(false));
            UI.with(|ui| { if let Some(s) = ui.borrow_mut().as_mut() { s.phase = Phase::Settings; } });
            apply(mtm);
            show_result(mtm, &result.unwrap_or_else(|_| tr("Owner action failed. Check the saved SSH key and update the signed server package if needed.",
                "Действие владельца не выполнено. Проверьте сохранённый ключ SSH и при необходимости обновите подписанный пакет сервера.").into()));
        });
    });
}

fn invoke(
    mut request: serde_json::Value,
    password: Secret,
    key: Secret,
    pass: Secret,
    auth: AuthMode,
) -> Result<String, ()> {
    let library = library().ok_or(())?;
    if request["action"] == "status" {
        if let Ok(exe) = std::env::current_exe() {
            if let Ok(paths) = select_server_packages(&exe, None, host_signature_valid(&exe)) {
                request["offered_packages"] = serde_json::json!(paths);
            }
        }
    }
    let request = CString::new(request.to_string()).map_err(|_| ())?;
    let password = (auth == AuthMode::Password)
        .then(|| ZBuf::from_secret(&password))
        .flatten();
    let key = (auth == AuthMode::Key)
        .then(|| ZBuf::from_secret(&key))
        .flatten();
    let pass = ZBuf::from_secret(&pass);
    let mut output = ptr::null_mut();
    let mut error = ptr::null_mut();
    let code = unsafe {
        (library.owner)(
            request.as_ptr(),
            password.as_ref().map_or(ptr::null(), ZBuf::ptr),
            key.as_ref().map_or(ptr::null(), ZBuf::ptr),
            pass.as_ref().map_or(ptr::null(), ZBuf::ptr),
            &mut output,
            &mut error,
        )
    };
    if !error.is_null() {
        unsafe { (library.free)(error) };
    }
    if output.is_null() {
        return Err(());
    }
    let text = unsafe { CStr::from_ptr(output) }
        .to_string_lossy()
        .into_owned();
    unsafe { (library.free)(output) };
    if code != 0 {
        return Err(());
    }
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v["text"].as_str().map(str::to_owned))
        .ok_or(())
}

fn show_result(mtm: MainThreadMarker, text: &str) {
    show_text(mtm, tr("Owner status", "Статус владельца"), text);
}

pub(super) fn show_error(mtm: MainThreadMarker, text: &str) {
    let visible = UI.with(|ui| {
        ui.borrow()
            .as_ref()
            .is_some_and(|state| unsafe { msg_send![&*state.fields.window, isVisible] })
    });
    if visible {
        show_text(mtm, tr("Own server", "Свой сервер"), text);
    }
}

fn show_text(mtm: MainThreadMarker, title: &str, text: &str) {
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&ns(title));
    let label = NSTextField::labelWithString(mtm, &ns(text));
    place(
        &label,
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(
                480.0,
                (text
                    .lines()
                    .map(|line| line.chars().count().max(1).div_ceil(32))
                    .sum::<usize>()
                    .max(4) as f64)
                    * 24.0,
            ),
        ),
    );
    unsafe {
        let scroll: Retained<AnyObject> = msg_send![objc2::class!(NSScrollView), new];
        let _: () = msg_send![&*scroll, setFrame: NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(500.0, 320.0))];
        let _: () = msg_send![&*scroll, setHasVerticalScroller: true];
        let _: () = msg_send![&*label, setSelectable: true];
        let _: () = msg_send![&*label, setMaximumNumberOfLines: 0isize];
        let _: () = msg_send![&*label, setUsesSingleLineMode: false];
        let cell: *mut AnyObject = msg_send![&*label, cell];
        if !cell.is_null() {
            let _: () = msg_send![cell, setWraps: true];
            let _: () = msg_send![cell, setLineBreakMode: 1isize];
            let _: () = msg_send![cell, setTruncatesLastVisibleLine: false];
        }
        let _: () = msg_send![&*scroll, setDocumentView: &*label];
        let _: () = msg_send![&*alert, setAccessoryView: &*scroll];
    }
    let _ = alert.addButtonWithTitle(&ns(tr("Close", "Закрыть")));
    alert.runModal();
}
