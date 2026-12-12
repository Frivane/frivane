use crate::menu_l10n::tr;

const SEND_DIAGNOSTICS: (&str, &str) = (
    "Copy the diagnostics and send them to the person who invited you.",
    "Скопируйте диагностику и отправьте её тому, кто вас пригласил.",
);

fn with_diagnostics(en: &'static str, ru: &'static str) -> String {
    format!(
        "{} {}",
        tr(en, ru),
        tr(SEND_DIAGNOSTICS.0, SEND_DIAGNOSTICS.1)
    )
}

/// CHG-2026-11-12-24: why an administrator approval was refused (exit
/// 67), from its refusal code (`identity_authorization`: the
/// `identity_`, `filter_` and `gateway_` codes; the gateway's stderr
/// writes `code:` before it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A prompt was shown and not answered with a password (cancelled,
    /// denied, unanswered), or the code is unknown: trying again works.
    Prompted,
    /// No prompt was shown: AEGIS's rule is absent and could not be
    /// registered, or it (or Apple's rule AEGIS proves with) is not in
    /// the expected state. Trying again cannot help.
    Rule,
    /// No prompt was shown: Authorization Services failed.
    Service,
    /// The password was accepted, but macOS did not let the approval
    /// be proved to the network extension; nothing was sent.
    Unconfirmed,
}

pub fn refusal(code: Option<&str>) -> Refusal {
    let Some(code) = code else {
        return Refusal::Prompted;
    };
    let code = code.strip_prefix("code:").unwrap_or(code);
    if code.ends_with("_authorization_right_inadmissible")
        || code.ends_with("_authorization_right_unregistered")
        || code == "identity_authorization_proof_rule_unexpected"
    {
        Refusal::Rule
    } else if code.ends_with("_authorization_unavailable") {
        Refusal::Service
    } else if code == "identity_authorization_unprovable" {
        Refusal::Unconfirmed
    } else {
        Refusal::Prompted
    }
}

/// The change an exit 67 refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    Join,
    Import,
    Gateway,
}

/// Exit 67 when no password could approve the change (`refusal` is not
/// `Prompted`): why, that nothing changed, what to do, and the
/// diagnostics. A rule or a failed service showed no prompt, so trying
/// again will not help; an approval macOS did not confirm may pass once
/// more (as `troubleshooting.md` and `uninstall-app.sh` say for
/// `identity_authorization_unprovable`). `None` when a prompt was shown:
/// the verb's own "try again" text applies.
pub fn no_prompt(approval: Approval, code: Option<&str>) -> Option<String> {
    let join = approval == Approval::Join;
    let outcome = if join {
        tr(
            "so nothing was installed.",
            "поэтому ничего не установлено.",
        )
    } else {
        tr("so nothing was changed.", "поэтому ничего не изменено.")
    };
    let why = match refusal(code) {
        Refusal::Prompted => return None,
        Refusal::Unconfirmed => {
            let retry = match approval {
                Approval::Join => tr(
                    "Choose Join with Invitation once more with the same file. If this message comes back, keep the invitation file,",
                    "Ещё раз выберите «Присоединиться по приглашению…» с тем же файлом. Если сообщение повторится, сохраните файл приглашения,",
                ),
                Approval::Import => tr(
                    "Try the import once more. If this message comes back,",
                    "Повторите импорт ещё раз. Если сообщение повторится,",
                ),
                Approval::Gateway => tr(
                    "Try once more. If this message comes back,",
                    "Попробуйте ещё раз. Если сообщение повторится,",
                ),
            };
            return Some(format!(
                "{} {outcome} {retry} {}",
                tr(
                    "The administrator password was accepted, but macOS did not confirm the approval to the Frivane network extension,",
                    "Пароль администратора принят, но macOS не подтвердила это одобрение сетевому расширению Frivane,",
                ),
                tr(
                    "copy the diagnostics and send them to the person who invited you.",
                    "скопируйте диагностику и отправьте её тому, кто вас пригласил.",
                ),
            ));
        }
        Refusal::Rule => tr(
            "Frivane could not ask for the administrator password because this Mac's system authorization rule for Frivane is not in the expected state,",
            "Frivane не удалось запросить пароль администратора: системное правило авторизации для Frivane на этом Mac не в ожидаемом состоянии,",
        ),
        Refusal::Service => tr(
            "Frivane could not ask for the administrator password because the macOS authorization service failed,",
            "Frivane не удалось запросить пароль администратора: служба авторизации macOS дала сбой,",
        ),
    };
    let mut text = format!(
        "{why} {outcome} {}",
        tr(
            "Trying again will not help.",
            "Повторять попытку бесполезно."
        )
    );
    if join {
        text.push(' ');
        text.push_str(tr(
            "Keep the invitation file.",
            "Сохраните файл приглашения.",
        ));
    }
    text.push(' ');
    text.push_str(tr(SEND_DIAGNOSTICS.0, SEND_DIAGNOSTICS.1));
    Some(text)
}

/// `message` and, when the host reported the rule that refused an
/// approval (`super::authorization_rule_line`), its state and failed
/// fields, so a screenshot of the alert already names them.
pub fn with_rule(message: &str, rule_line: Option<&str>) -> String {
    let Some(line) = rule_line else {
        return message.to_owned();
    };
    let state = super::field(line, "state").unwrap_or("unknown");
    match super::field(line, "failed").filter(|failed| *failed != "-") {
        Some(failed) => format!("{message} ({} {state} {failed})", tr("rule:", "правило:")),
        None => format!("{message} ({} {state})", tr("rule:", "правило:")),
    }
}

/// `--request-activation`'s exit code. Exit 15 also carries
/// `provider_service_error`: a foreign signer or an incompatible reply
/// is not fixed by a reboot; an older AEGIS build (`stale_aegis_provider`
/// or no such error) is.
pub fn activation(exit: Option<i32>, service_error: Option<&str>) -> String {
    match exit {
        Some(0) => tr("The Frivane network extension is on.", "Сетевое расширение Frivane включено.").into(),
        Some(10) => tr(
            "macOS finishes turning on the Frivane network extension after a restart. Restart the Mac, then open Frivane again.",
            "macOS завершит включение сетевого расширения Frivane после перезагрузки. Перезагрузите Mac и снова откройте Frivane.",
        )
        .into(),
        Some(11) => with_diagnostics(
            "macOS could not turn on the Frivane network extension.",
            "macOS не удалось включить сетевое расширение Frivane.",
        ),
        Some(12) => tr(
            "The request to turn on the Frivane network extension was cancelled.",
            "Запрос на включение сетевого расширения Frivane отменён.",
        )
        .into(),
        Some(13) => tr(
            "A newer or equal version of the Frivane network extension is already installed. Install the newest Frivane app and try again.",
            "Уже установлена такая же или более новая версия сетевого расширения Frivane. Установите самую новую версию Frivane и повторите попытку.",
        )
        .into(),
        Some(14) => tr(
            "macOS is waiting for you to allow Frivane in System Settings. Switch Frivane on there, then choose Finish Setup again.",
            "macOS ждёт, пока вы разрешите Frivane в Системных настройках. Включите там Frivane и снова выберите «Завершить настройку…».",
        )
        .into(),
        Some(15)
            if matches!(
                service_error,
                Some(
                    "peer_requirement_unsatisfied" | "provider_readiness_reply_incompatible"
                )
            ) =>
        {
            tr(
                "macOS completed the activation request, but the extension that answered is not this Frivane build. Restarting the Mac does not replace it.",
                "macOS завершила запрос на включение, но ответило не это сетевое расширение Frivane. Перезагрузка не поможет.",
            )
            .into()
        }
        Some(15) => tr(
            "macOS completed the activation request, but the new Frivane network extension is not ready. Restart the Mac, then choose Finish Setup again.",
            "macOS завершила запрос на включение, но новое сетевое расширение Frivane ещё не готово. Перезагрузите Mac, затем снова выберите «Завершить настройку…».",
        )
        .into(),
        Some(75) | None => tr(
            "macOS did not answer in time. Choose Finish Setup again.",
            "macOS не ответила вовремя. Снова выберите «Завершить настройку…».",
        )
        .into(),
        Some(_) => with_diagnostics(
            "macOS refused the request.",
            "macOS отклонила запрос.",
        ),
    }
}

/// `--enable-filter`'s outcome name.
pub fn enable_filter(outcome: Option<&str>) -> String {
    match outcome {
        Some("ok") => tr("The leak guard is on.", "Защита от утечек включена.").into(),
        Some("permission_denied") => tr(
            "The leak guard needs your permission. Choose Turn On Leak Guard again and click Allow when macOS asks whether Frivane may filter network content.",
            "Защите от утечек нужно ваше разрешение. Снова выберите «Включить защиту от утечек…» и нажмите «Разрешить», когда macOS спросит, может ли Frivane фильтровать сетевой контент.",
        )
        .into(),
        Some("timeout") => tr(
            "macOS did not answer in time. Choose Turn On Leak Guard again and answer the macOS alert.",
            "macOS не ответила вовремя. Снова выберите «Включить защиту от утечек…» и ответьте на запрос macOS.",
        )
        .into(),
        _ => with_diagnostics(
            "macOS could not turn on the leak guard.",
            "macOS не удалось включить защиту от утечек.",
        ),
    }
}

/// `--import`'s exit code and stderr code.
pub fn import(exit: Option<i32>, code: Option<&str>) -> String {
    match (exit, code) {
        (Some(0), _) => tr("Your invitation was imported.", "Приглашение импортировано.").into(),
        (Some(66), Some("import_source_missing")) => tr(
            "This folder is incomplete. Choose the Frivane folder you received: it holds exactly two folders, bundle and identity, with your enrolled identity.",
            "Папка неполная. Выберите полученную папку Frivane: в ней ровно две папки, bundle и identity, с вашим удостоверением.",
        )
        .into(),
        (Some(66), Some("import_source_not_private" | "import_source_not_owned")) => tr(
            "This folder must be private to you. In Finder select it, choose File > Get Info, and under Sharing & Permissions set every entry other than you to No Access (also for the bundle and identity folders inside), then try again.",
            "Папка должна быть доступна только вам. Выберите её в Finder, выберите «Файл» > «Свойства» и в разделе «Общий доступ и права доступа» установите «Нет доступа» для всех, кроме вас (и для папок bundle и identity внутри), затем повторите.",
        )
        .into(),
        (Some(66), Some("import_source_unexpected_entry")) => tr(
            "This folder holds an item Frivane does not expect. It must hold only the bundle and identity folders it came with. Finder may have added a hidden .DS_Store file: in Finder press Shift-Command-Period to show hidden files, move .DS_Store to the Trash, and try again.",
            "В папке есть лишний объект: в ней должны быть только папки bundle и identity. Finder мог добавить скрытый файл .DS_Store: нажмите в Finder Shift-Command-точка, чтобы показать скрытые файлы, переместите .DS_Store в Корзину и повторите.",
        )
        .into(),
        (Some(66), Some("import_source_symlink" | "import_source_not_directory")) => tr(
            "Choose the folder itself, not an alias to it.",
            "Выберите саму папку, а не псевдоним.",
        )
        .into(),
        (Some(66), _) => tr(
            "Frivane could not read this folder as an invitation. Choose the Frivane folder you received and try again.",
            "Frivane не удалось прочитать эту папку как приглашение. Выберите полученную папку Frivane и повторите.",
        )
        .into(),
        (Some(67), code) => no_prompt(Approval::Import, code).unwrap_or_else(|| {
            tr(
                "No administrator approved the import. Nothing was changed.",
                "Администратор не подтвердил импорт. Ничего не изменено.",
            )
            .into()
        }),
        (Some(65), Some("session_live")) => tr(
            "Disconnect first, then import.",
            "Сначала отключитесь, затем импортируйте.",
        )
        .into(),
        (Some(65), _) => tr(
            "The Frivane network extension refused this invitation. Ask the person who invited you for a new one.",
            "Сетевое расширение Frivane отклонило это приглашение. Попросите у пригласившего новое.",
        )
        .into(),
        (Some(69), _) => tr(
            "The Frivane network extension is not running. Choose Finish Setup first.",
            "Сетевое расширение Frivane не запущено. Сначала выберите «Завершить настройку…».",
        )
        .into(),
        (Some(73), _) => tr(
            "Your invitation was imported, but its folder could not be removed completely. Move it to the Trash yourself.",
            "Приглашение импортировано, но папку не удалось удалить полностью. Переместите её в Корзину сами.",
        )
        .into(),
        (Some(74), _) => with_diagnostics(
            "Your invitation was imported, but the previous identity could not be removed completely.",
            "Приглашение импортировано, но прежнее удостоверение не удалось удалить полностью.",
        ),
        (Some(76), _) => tr(
            "Frivane could not confirm what was imported. Your folder was kept. Try again.",
            "Frivane не удалось подтвердить, что именно импортировано. Папка сохранена. Повторите попытку.",
        )
        .into(),
        (Some(75 | 77), _) | (None, _) => tr(
            "Frivane could not confirm the import. Your folder was kept. Try the import again.",
            "Frivane не удалось подтвердить импорт. Папка сохранена. Повторите импорт.",
        )
        .into(),
        (Some(_), _) => with_diagnostics("The import failed.", "Импорт не удался."),
    }
}

/// v45: why an invitation file was refused (`invite_package` code),
/// before or by `--enroll` (exit 40).
pub fn invitation_file(code: Option<&str>) -> String {
    match code {
        Some("invite_symlink" | "invite_not_regular") => tr(
            "Choose the invitation file itself, not an alias or a folder.",
            "Выберите сам файл приглашения, а не псевдоним или папку.",
        )
        .into(),
        Some("invite_extension_required") => tr(
            "Choose the invitation file you received: its name ends in .aegis-invite.",
            "Выберите полученный файл приглашения: его имя оканчивается на .aegis-invite.",
        )
        .into(),
        Some(
            "invite_not_owned" | "invite_linked" | "invite_writable_by_others"
            | "invite_not_canonical_path",
        ) => tr(
            "Frivane cannot use the invitation file where it is. Move it to your Downloads folder and try again.",
            "Frivane не может использовать файл приглашения в этом месте. Переместите его в папку «Загрузки» и повторите.",
        )
        .into(),
        Some("invite_missing" | "invite_unreadable") => tr(
            "Frivane could not read the invitation file. Choose it again.",
            "Frivane не удалось прочитать файл приглашения. Выберите его снова.",
        )
        .into(),
        _ => tr(
            "This file is not a valid Frivane invitation, or it was changed. Ask the person who invited you to send it again.",
            "Этот файл — не действующее приглашение Frivane, или он был изменён. Попросите пригласившего прислать его снова.",
        )
        .into(),
    }
}

/// v45: `--enroll`'s exit code and stderr code.
pub fn join(exit: Option<i32>, code: Option<&str>) -> String {
    match (exit, code) {
        (Some(0), _) => tr(
            "You joined Frivane. Choose Connect to start the tunnel.",
            "Вы присоединились к Frivane. Выберите «Подключить», чтобы запустить туннель.",
        )
        .into(),
        (Some(73), _) => tr(
            "You joined Frivane, but some temporary files could not be removed. Choose Connect to start the tunnel.",
            "Вы присоединились к Frivane, но часть временных файлов не удалось удалить. Выберите «Подключить», чтобы запустить туннель.",
        )
        .into(),
        (Some(74), _) => with_diagnostics(
            "You joined Frivane, but the previous identity could not be removed completely.",
            "Вы присоединились к Frivane, но прежнее удостоверение не удалось удалить полностью.",
        ),
        (Some(40), code) => invitation_file(code),
        (Some(41), _) => tr(
            "This Mac already has a working Frivane identity. Join with another invitation only if the person who invited you asked you to.",
            "На этом Mac уже есть рабочее удостоверение Frivane. Присоединяйтесь по другому приглашению, только если вас об этом попросил пригласивший.",
        )
        .into(),
        (Some(42), _) | (Some(65), Some("session_live")) => tr(
            "Disconnect first, then join.",
            "Сначала отключитесь, затем присоединяйтесь.",
        )
        .into(),
        (Some(43), _) => tr(
            "This invitation has expired or was already used. Ask the person who invited you for a new one.",
            "Срок действия приглашения истёк, или оно уже использовано. Попросите у пригласившего новое.",
        )
        .into(),
        (Some(44), _) => tr(
            "Frivane could not reach its server. Check the internet connection, then try again with the same invitation file.",
            "Frivane не удалось связаться со своим сервером. Проверьте подключение к интернету и повторите с тем же файлом приглашения.",
        )
        .into(),
        (Some(45), Some("enroll_certificate_expired")) => tr(
            "The certificate issued for this invitation has already expired. Ask the person who invited you for a new invitation.",
            "Сертификат, выданный по этому приглашению, уже истёк. Попросите у пригласившего новое приглашение.",
        )
        .into(),
        (Some(45), Some("enroll_certificate_not_yet_valid" | "enroll_clock_failed")) => tr(
            "This Mac's date and time look wrong. Turn on Set time and date automatically in System Settings > General > Date & Time, then try again.",
            "Дата и время на этом Mac, похоже, неверны. Включите «Устанавливать дату и время автоматически» в «Системные настройки» > «Основные» > «Дата и время» и повторите.",
        )
        .into(),
        (Some(45), Some("enroll_busy")) => tr(
            "Frivane is already joining with this invitation. Wait a minute, then try again.",
            "Frivane уже присоединяется по этому приглашению. Подождите минуту и повторите.",
        )
        .into(),
        (Some(45 | 66), _) => with_diagnostics(
            "Frivane could not prepare this Mac for joining.",
            "Frivane не удалось подготовить этот Mac к присоединению.",
        ),
        (Some(46), _) => with_diagnostics(
            "The Frivane server cannot accept this Mac until the person who invited you fixes it there.",
            "Сервер Frivane не примет этот Mac, пока пригласивший не исправит это на сервере.",
        ),
        (Some(67), code) => no_prompt(Approval::Join, code).unwrap_or_else(|| {
            tr(
                "No administrator password was entered, so nothing was installed. Choose Join with Invitation again with the same file to finish.",
                "Пароль администратора не введён, поэтому ничего не установлено. Снова выберите «Присоединиться по приглашению…» с тем же файлом, чтобы завершить.",
            )
            .into()
        }),
        (Some(69), _) => tr(
            "The Frivane network extension is not running. Choose Set Up Frivane first.",
            "Сетевое расширение Frivane не запущено. Сначала выберите «Настроить Frivane…».",
        )
        .into(),
        (Some(65), _) => with_diagnostics(
            "The Frivane network extension refused the new identity.",
            "Сетевое расширение Frivane отклонило новое удостоверение.",
        ),
        (Some(75..=77), _) | (None, _) => tr(
            "Frivane could not confirm the result. Try again with the same invitation file.",
            "Frivane не удалось подтвердить результат. Повторите с тем же файлом приглашения.",
        )
        .into(),
        (Some(crate::host_lifecycle::EXIT_ENROLL_PROFILE_DEFERRED), code) => with_code(
            tr(
                "Your Frivane identity is ready. Choose Connect.",
                "Удостоверение Frivane готово. Выберите «Подключить».",
            ),
            code,
        ),
        (
            Some(2),
            Some(
                code @ ("existing_provider_profile_refused" | "exact_owned_profile_required"),
            ),
        ) => with_code(&profile(Some(code)), Some(code)),
        (Some(_), _) => with_diagnostics("Joining failed.", "Присоединиться не удалось."),
    }
}

/// A provider query (`--profile-terms`, `--status`) that failed.
pub fn provider(exit: Option<i32>) -> String {
    match exit {
        Some(65) => tr(
            "The Frivane network extension refused the request. If you have not joined with your invitation yet, do that first; otherwise copy the diagnostics and send them to the person who invited you.",
            "Сетевое расширение Frivane отклонило запрос. Если вы ещё не присоединились по приглашению, сначала сделайте это; иначе скопируйте диагностику и отправьте её тому, кто вас пригласил.",
        )
        .into(),
        Some(69) => tr(
            "The Frivane network extension is not running. Choose Finish Setup first.",
            "Сетевое расширение Frivane не запущено. Сначала выберите «Завершить настройку…».",
        )
        .into(),
        _ => tr(
            "The Frivane network extension did not answer in time. Try again.",
            "Сетевое расширение Frivane не ответило вовремя. Повторите попытку.",
        )
        .into(),
    }
}

/// `message` and, when the host named one, its code for support.
pub fn with_code(message: &str, code: Option<&str>) -> String {
    match code {
        Some(code) => format!("{message} ({} {code})", tr("code:", "код:")),
        None => message.to_owned(),
    }
}

/// A profile verb (`--save-profile`, `--connect`, `--disconnect`).
pub fn profile(code: Option<&str>) -> String {
    match code {
        Some("connect_state_refused") => tr(
            "The tunnel is already connecting or connected.",
            "Туннель уже подключается или подключён.",
        )
        .into(),
        Some("existing_profile_not_idle") => tr(
            "Disconnect first, then try again.",
            "Сначала отключитесь, затем повторите.",
        )
        .into(),
        Some("exact_owned_profile_required") => tr(
            "The saved Frivane VPN configuration does not match your current server. Choose Connect again. If this message comes back, remove the Frivane VPN configuration in System Settings > VPN, then choose Connect.",
            "Сохранённая конфигурация VPN Frivane не подходит к текущему серверу. Снова выберите «Подключить». Если сообщение повторится, удалите конфигурацию VPN Frivane в «Системные настройки» > VPN и выберите «Подключить».",
        )
        .into(),
        Some("multiple_provider_profiles_refused") => tr(
            "More than one Frivane VPN configuration exists. Remove the extra ones in System Settings > VPN, then try again.",
            "Есть несколько конфигураций VPN Frivane. Удалите лишние в «Системные настройки» > VPN и повторите.",
        )
        .into(),
        Some("operation_expired") => tr(
            "macOS did not answer in time. If it asked to add a VPN configuration, allow it, then try again.",
            "macOS не ответила вовремя. Если она просила добавить конфигурацию VPN, разрешите и повторите.",
        )
        .into(),
        Some("profile_save_failed") => tr(
            "The VPN configuration was not added. Try again and allow it when macOS asks (your password or Touch ID).",
            "Конфигурация VPN не добавлена. Повторите и разрешите, когда macOS спросит (пароль или Touch ID).",
        )
        .into(),
        Some("profile_relay_mismatch") => tr(
            "Your invitation names a different relay than the VPN configuration. Try again; Frivane updates the configuration.",
            "Ваше приглашение указывает другой сервер, чем конфигурация VPN. Повторите — Frivane обновит конфигурацию.",
        )
        .into(),
        Some("provider_start_refused") => with_diagnostics(
            "macOS refused to start the tunnel.",
            "macOS отказалась запустить туннель.",
        ),
        _ => with_diagnostics(
            "The VPN configuration could not be used.",
            "Не удалось использовать конфигурацию VPN.",
        ),
    }
}
