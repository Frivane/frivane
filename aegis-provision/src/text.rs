use crate::error::ErrorCode;

#[path = "update_profile_advice.rs"]
pub(crate) mod update_profile_advice;

#[path = "text_es.rs"]
mod es;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
    Es,
}

impl Lang {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ru" => Some(Self::Ru),
            "en" => Some(Self::En),
            "es" => Some(Self::Es),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Stage {
    Connecting = 0,
    Checking = 1,
    Installing = 2,
    Configuring = 3,
    Enrolling = 4,
}

impl Stage {
    pub fn code(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Checking => "checking",
            Self::Installing => "installing",
            Self::Configuring => "configuring",
            Self::Enrolling => "enrolling",
        }
    }

    pub fn from_i32(value: i32) -> Option<Self> {
        Some(match value {
            0 => Self::Connecting,
            1 => Self::Checking,
            2 => Self::Installing,
            3 => Self::Configuring,
            4 => Self::Enrolling,
            _ => return None,
        })
    }
}

pub fn stage_title(stage: Stage, lang: Lang) -> &'static str {
    match (stage, lang) {
        (stage, Lang::Es) => es::stage_title(stage),
        (Stage::Connecting, Lang::Ru) => "Подключаемся",
        (Stage::Connecting, Lang::En) => "Connecting",
        (Stage::Checking, Lang::Ru) => "Проверяем сервер",
        (Stage::Checking, Lang::En) => "Checking the server",
        (Stage::Installing, Lang::Ru) => "Устанавливаем",
        (Stage::Installing, Lang::En) => "Installing",
        (Stage::Configuring, Lang::Ru) => "Настраиваем защиту",
        (Stage::Configuring, Lang::En) => "Configuring protection",
        (Stage::Enrolling, Lang::Ru) => "Подключаем это устройство",
        (Stage::Enrolling, Lang::En) => "Connecting this device",
    }
}

/// Device id is the token before a cause suffix (` [busy] …`). The cause
/// stays in the receipt detail and is not copied into the cancel command.
fn invitation_device_id(field: &str) -> &str {
    let token = field.split([' ', '[']).next().unwrap_or("");
    if !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        token
    } else {
        ""
    }
}

pub fn sentence(code: ErrorCode, lang: Lang, detail: &str) -> String {
    if code == ErrorCode::PackageSignature && detail == "server_sha256_mismatch" {
        return match lang {
            Lang::Ru => "SHA-256 копии сервера не совпадает с хешем пакета. Запуск отменён.",
            Lang::En => "The server copy's SHA-256 differs from the package hash. Execution stopped.",
            Lang::Es => "El SHA-256 de la copia del servidor no coincide con el del paquete. Se canceló la ejecución.",
        }
        .to_owned();
    }
    if code == ErrorCode::CommitApplied && detail.starts_with("invite_") {
        let mut fields = detail.splitn(3, ':');
        let (kind, op, id) = (
            fields.next().unwrap_or(""),
            fields.next().unwrap_or(""),
            invitation_device_id(fields.next().unwrap_or("")),
        );
        let state = match (op, lang) {
            ("reuse", Lang::Ru) => "Пакет сервера не менялся.",
            ("reuse", Lang::En) => "The server package was unchanged.",
            ("reuse", Lang::Es) => "El paquete del servidor no se ha modificado.",
            (_, Lang::Es) => {
                "El servidor se ha instalado o actualizado; su paquete está confirmado."
            }
            (_, Lang::Ru) => "Сервер установлен/обновлён; пакет зафиксирован.",
            (_, Lang::En) => "The server was installed/updated; its package is finalized.",
        };
        let next = match (kind, lang) {
            ("invite_cancelled", Lang::Ru) => format!("Приглашение отменено, ID {id} недействителен навсегда. Повторите тот же пакет с новым ID."),
            ("invite_cancelled", Lang::En) => format!("Invitation cancelled; ID {id} is permanently invalid. Retry the exact package with a new ID."),
            ("invite_manual", Lang::Ru) => format!("Отмена приглашения не подтверждена. На сервере проверьте ID {id}. Если устройство уже работает, не отзывайте его. Если приглашение ещё не использовали, отмените его на сервере и повторите установку с тем же пакетом и новым ID.\nСписок устройств на сервере: aegis-server own-server devices\nОтмена неиспользованного приглашения на сервере: aegis-server device --registry /var/lib/aegis-own/registry.json cancel-enrollment --authority-config /etc/aegis-own/authority.toml --device-id={id}"),
            ("invite_manual", Lang::En) => format!("Invitation cancellation is unconfirmed. Check ID {id} on the server. If the device is already working, do not revoke it. If the invitation has not been used, cancel it on the server and retry setup with the same package and a new ID.\nList devices on the server: aegis-server own-server devices\nCancel the unused invitation on the server: aegis-server device --registry /var/lib/aegis-own/registry.json cancel-enrollment --authority-config /etc/aegis-own/authority.toml --device-id={id}"),
            (_, Lang::Es) => es::invitation_next(kind, id),
            (_, Lang::Ru) => "Приглашение не создано. Создайте его заново обычной командой приглашения.".into(),
            (_, Lang::En) => "No invitation created. Create one with the ordinary Invite command.".into(),
        };
        return format!("{state} {next}");
    }
    let base = match (code, lang) {
        (ErrorCode::UpdateProfileChanged, _) => return update_profile_advice::sentence(lang, detail).to_owned(),
        (code, Lang::Es) => es::sentence(code),
        (ErrorCode::EmptyHost, Lang::Ru) => "Укажите адрес сервера.",
        (ErrorCode::EmptyHost, Lang::En) => "Enter the server address.",
        (ErrorCode::BadPort, Lang::Ru) => {
            "Порт — число от 1 до 65535. Порты SSH, защиты и подключения устройств должны различаться."
        }
        (ErrorCode::BadPort, Lang::En) => {
            "Use a port from 1 to 65535. The SSH, protection, and device ports must differ."
        }
        (ErrorCode::EmptyUser, Lang::Ru) => "Укажите имя пользователя.",
        (ErrorCode::EmptyUser, Lang::En) => "Enter the login.",
        (ErrorCode::AuthMissing, Lang::Ru) => "Нужен пароль или приватный ключ.",
        (ErrorCode::AuthMissing, Lang::En) => "A password or a private key is required.",
        (ErrorCode::AuthAmbiguous, Lang::Ru) => "Укажите либо пароль, либо приватный ключ.",
        (ErrorCode::AuthAmbiguous, Lang::En) => "Provide either a password or a private key.",
        (ErrorCode::KeyInvalid, Lang::Ru) => "Файл ключа не читается.",
        (ErrorCode::KeyInvalid, Lang::En) => "The private key could not be read.",
        (ErrorCode::KeyEncrypted, Lang::Ru) => "Ключ зашифрован. Введите парольную фразу.",
        (ErrorCode::KeyEncrypted, Lang::En) => "The key is encrypted. Enter its passphrase.",
        (ErrorCode::KeyPassphrase, Lang::Ru) => "Парольная фраза к ключу не подошла.",
        (ErrorCode::KeyPassphrase, Lang::En) => "The key passphrase was rejected.",
        (ErrorCode::KeyUnsupported, Lang::Ru) => {
            "Этот тип ключа не поддерживается. Нужен Ed25519, ECDSA или RSA."
        }
        (ErrorCode::KeyUnsupported, Lang::En) => {
            "This key type is not supported. Use Ed25519, ECDSA, or RSA."
        }
        (ErrorCode::HostKeyRejected, Lang::Ru) => {
            "Подключение отменено: ключ сервера не подтверждён."
        }
        (ErrorCode::HostKeyRejected, Lang::En) => {
            "Connection cancelled: the server key was not confirmed."
        }
        (ErrorCode::HostKeyMismatch, Lang::Ru) => {
            "Отпечаток ключа сервера не совпадает с сохранённым. Подключение остановлено."
        }
        (ErrorCode::HostKeyMismatch, Lang::En) => {
            "The server key does not match the saved fingerprint. Connection stopped."
        }
        (ErrorCode::HostKeyUnconfirmed, Lang::Ru) => {
            "Подтвердите отпечаток ключа сервера и повторите подключение."
        }
        (ErrorCode::HostKeyUnconfirmed, Lang::En) => {
            "Confirm the server key fingerprint, then connect again."
        }
        (ErrorCode::HostKeyCertificate, Lang::Ru) => {
            "Сервер показал сертификат вместо ключа. Такое подключение не принимается."
        }
        (ErrorCode::HostKeyCertificate, Lang::En) => {
            "The server offered a certificate instead of a key. That connection is refused."
        }
        (ErrorCode::ConnectFailed, Lang::Ru) => "Не удалось подключиться к серверу.",
        (ErrorCode::ConnectFailed, Lang::En) => "Could not connect to the server.",
        (ErrorCode::AuthFailed, Lang::Ru) => "Сервер не принял пароль или ключ.",
        (ErrorCode::AuthFailed, Lang::En) => "The server rejected the password or key.",
        (ErrorCode::SudoRequired, Lang::Ru) => {
            "Войдите как root или как пользователь с правом sudo."
        }
        (ErrorCode::SudoRequired, Lang::En) => "Sign in as root, or as a user who can sudo.",
        (ErrorCode::SudoPasswordRequired, Lang::Ru) => {
            "Для sudo нужен пароль. Войдите по паролю или включите sudo без пароля."
        }
        (ErrorCode::SudoPasswordRequired, Lang::En) => {
            "sudo needs a password. Sign in with a password, or allow passwordless sudo."
        }
        (ErrorCode::SudoFailed, Lang::Ru) => "sudo не принял пароль.",
        (ErrorCode::SudoFailed, Lang::En) => "sudo rejected the password.",
        (ErrorCode::OsUnsupported, Lang::Ru) => "Нужна Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Debian 12 или Debian 13.",
        (ErrorCode::OsUnsupported, Lang::En) => {
            "Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Debian 12, or Debian 13 is required."
        }
        (ErrorCode::ArchUnsupported, Lang::Ru) => {
            "Для архитектуры этого сервера в приложении нет пакета. Нужен x86_64 или aarch64."
        }
        (ErrorCode::ArchUnsupported, Lang::En) => {
            "This app has no package for the server's architecture. It needs x86_64 or aarch64."
        }
        (ErrorCode::SystemdRequired, Lang::Ru) => {
            "Нужен systemd: так Ubuntu и Debian запускают службы."
        }
        (ErrorCode::SystemdRequired, Lang::En) => {
            "The server needs systemd, which is how Ubuntu and Debian run services."
        }
        (ErrorCode::DiskFull, Lang::Ru) => {
            "На диске сервера недостаточно места. Нужен хотя бы 1 ГиБ."
        }
        (ErrorCode::DiskFull, Lang::En) => {
            "The server does not have enough free disk. It needs at least 1 GiB."
        }
        (ErrorCode::PortBusy, Lang::Ru) => "Нужный порт уже занят.",
        (ErrorCode::PortBusy, Lang::En) => "A required port is already in use.",
        (ErrorCode::UdpPortBusy, Lang::Ru) => {
            "На сервере уже занят UDP-порт, нужный для QUIC (обычно другим сервером QUIC или HTTP/3). Освободите его или включите «Только TCP». Порт:"
        }
        (ErrorCode::UdpPortBusy, Lang::En) => {
            "Something on the server already holds the UDP port QUIC needs (usually another QUIC or HTTP/3 server). Free it, or choose TCP only. Port:"
        }
        (ErrorCode::ToolMissing, Lang::Ru) => {
            "На сервере нет openssl или python3. Поставьте их из пакетов системы."
        }
        (ErrorCode::ToolMissing, Lang::En) => {
            "The server is missing openssl or python3. Install them from the system packages."
        }
        (ErrorCode::PackagesUnavailable, Lang::Ru) => {
            "Не удалось поставить пакет nftables на этом сервере."
        }
        (ErrorCode::PackagesUnavailable, Lang::En) => {
            "Could not install the nftables package on this server."
        }
        (ErrorCode::ExistingChoiceRequired, Lang::Ru) => {
            "На сервере уже стоит Frivane. Выберите: обновить или оставить как есть."
        }
        (ErrorCode::ExistingChoiceRequired, Lang::En) => {
            "Frivane is already installed. Choose update, or leave it as it is."
        }
        (ErrorCode::ExistingCancelled, Lang::Ru) => "Установка отменена.",
        (ErrorCode::ExistingCancelled, Lang::En) => "Installation cancelled.",
        (ErrorCode::UnmanagedInstall, Lang::Ru) => {
            "На сервере найден другой Frivane. Эта установка его не меняет."
        }
        (ErrorCode::UnmanagedInstall, Lang::En) => {
            "Another Frivane install is present. This installer will not change it."
        }
        (ErrorCode::PackageInvalid, Lang::Ru) => "Пакет сервера повреждён.",
        (ErrorCode::PackageInvalid, Lang::En) => "The server package is damaged.",
        (ErrorCode::PackageSignature, Lang::Ru) => "Подпись пакета не подтвердилась.",
        (ErrorCode::PackageSignature, Lang::En) => "The package signature could not be confirmed.",
        (ErrorCode::PackageArch, Lang::Ru) => "Архитектура пакета не подходит этому серверу.",
        (ErrorCode::PackageArch, Lang::En) => {
            "The package architecture does not match this server."
        }
        (ErrorCode::RemoteFailed, Lang::Ru) => "Установщик на сервере остановился.",
        (ErrorCode::RemoteFailed, Lang::En) => "The installer on the server stopped.",
        (ErrorCode::UfwSshNotAllowed, Lang::Ru) => "Не удалось подтвердить, что UFW разрешает SSH этой сессии. Разрешите порт SSH командой из подробностей и повторите попытку.",
        (ErrorCode::UfwSshNotAllowed, Lang::En) => "Could not confirm that UFW permits this SSH session. Allow the SSH port using the command in the details and try again.",
        (ErrorCode::UpdateRegistryIncompatible, Lang::Ru) => "Формат реестра несовместим с прежним сервером. Нужна явная миграция; запуск после отката запрещён до успешной проверки.",
        (ErrorCode::UpdateRegistryIncompatible, Lang::En) => "The registry format is incompatible with the previous server. Explicit migration is required; restored services cannot start until validation succeeds.",
        (ErrorCode::RegistryMaintenanceUnavailable, Lang::Ru) => "На сервере стоит версия без шага обслуживания частных файлов реестра. Выполните явное обслуживание доверенным новым серверным файлом и повторите попытку. Восстановление прежней версии по-прежнему требует успешной проверки реестра.",
        (ErrorCode::RegistryMaintenanceUnavailable, Lang::En) => "The server version has no private registry maintenance command. Run explicit maintenance with a trusted newer server binary, then retry. Recovery of the previous version still requires successful registry validation.",
        (ErrorCode::LegacyJournal, Lang::Ru) => "Остался старый журнал без контрольных сумм резервных копий. Нужны ручное восстановление или подтверждённое удаление сервера.",
        (ErrorCode::LegacyJournal, Lang::En) => "A legacy journal has backups without checksums. Manual recovery or confirmed server removal is required.",
        (ErrorCode::CommitApplied, Lang::Ru) => "Изменения на сервере могли уже вступить в силу; завершение не подтверждено. Следуйте указанному шагу восстановления, не переустанавливайте вслепую.",
        (ErrorCode::CommitApplied, Lang::En) => "Server changes may already be applied; finalization is unconfirmed. Follow the indicated recovery step; do not reinstall blindly.",
        (ErrorCode::StateRecoveryFailed, Lang::Ru) => "Сервер не смог записать состояние прошлого обновления: диск заполнен или доступен только для чтения. Ничего нового не применялось, работает прежняя конфигурация. Освободите место на сервере и повторите попытку.",
        (ErrorCode::StateRecoveryFailed, Lang::En) => "The server could not record the state of an earlier update: its disk is full or read-only. This attempt was not applied and the previous configuration is still running. Free disk space on the server and try again.",
        (ErrorCode::Busy, Lang::Ru) => "На сервере уже идёт установка, обновление или удаление Frivane. Подождите до 10 минут и повторите попытку.",
        (ErrorCode::Busy, Lang::En) => "A Frivane install, update or removal is already running on the server. Wait up to 10 minutes and try again.",
        (ErrorCode::RunSuperseded, Lang::Ru) => "После этой попытки на сервере началась другая установка или обновление Frivane. Эта попытка остановлена и ничего не изменила; повторите её, когда другая закончится.",
        (ErrorCode::RunSuperseded, Lang::En) => "Another Frivane install or update started on the server after this attempt. This attempt stopped without changing anything; run it again once the other one ends.",
        (ErrorCode::CommitTimeout, Lang::Ru) => "Сервер не ответил вовремя: установка на нём, возможно, ещё завершается. Подождите до 10 минут и повторите; пока она идёт, повтор ответит, что сервер занят.",
        (ErrorCode::CommitTimeout, Lang::En) => "The server did not answer in time; the install may still be finishing there. Wait up to 10 minutes, then retry; until it is done, a retry reports that the server is busy.",
        (ErrorCode::RollbackFailed, Lang::Ru) => "Не удалось убрать незаконченную установку.",
        (ErrorCode::RollbackFailed, Lang::En) => "The unfinished install could not be removed.",
        (ErrorCode::UpdateRollbackFailed, Lang::Ru) => {
            "Обновление не применилось. Прежний сервер остался установленным, но запустить его снова не удалось."
        }
        (ErrorCode::UpdateRollbackFailed, Lang::En) => {
            "The update did not apply. The previous server is still installed, but it could not be started."
        }
        (ErrorCode::ForeignJournal, Lang::Ru) => {
            "На сервере остался журнал прошлой попытки. Сначала нужно вернуть прежний сервер."
        }
        (ErrorCode::ForeignJournal, Lang::En) => {
            "A journal from an earlier attempt is still on the server. The previous server has to be restored first."
        }
        (ErrorCode::EnrollFailed, Lang::Ru) => "Это устройство не удалось подключить.",
        (ErrorCode::EnrollFailed, Lang::En) => "This device could not be connected.",
        (ErrorCode::AuthorityNotReady, Lang::Ru) => {
            "Сервер не ответил вовремя. Приглашение не создавалось. Повторите попытку."
        }
        (ErrorCode::AuthorityNotReady, Lang::En) => {
            "The server did not answer in time. No invitation was issued; try again."
        }
        (ErrorCode::ConfirmationRequired, Lang::Ru) => "Удаление сервера требует подтверждения.",
        (ErrorCode::ConfirmationRequired, Lang::En) => "Removing the server requires confirmation.",
        (ErrorCode::PasswordInvalid, Lang::Ru) => {
            "Пароль пустой, слишком длинный или содержит недопустимые символы."
        }
        (ErrorCode::PasswordInvalid, Lang::En) => {
            "The password is empty, too long, or contains a forbidden character."
        }
        (ErrorCode::Internal, Lang::Ru) => "Внутренняя ошибка установки.",
        (ErrorCode::Internal, Lang::En) => "Internal installer error.",
    };
    if detail.is_empty() {
        base.to_owned()
    } else {
        format!("{base} {detail}")
    }
}

pub fn bound_detail(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() >= 180 {
            break;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installer_r3_invitation_guidance_names_state_new_id_and_manual_command() {
        for lang in [Lang::Ru, Lang::En, Lang::parse("es").unwrap()] {
            let cancelled = sentence(
                ErrorCode::CommitApplied,
                lang,
                "invite_cancelled:update:own-fixture",
            );
            let manual = sentence(
                ErrorCode::CommitApplied,
                lang,
                "invite_manual:reuse:own-fixture",
            );
            assert!(cancelled.contains("ID") && cancelled.contains("own-fixture"));
            assert!(!manual.contains("НОВЫМ") && !manual.contains("NEW"));
            let lines: Vec<_> = manual.lines().collect();
            assert_eq!(lines.len(), 3);
            assert!(lines[1].ends_with("aegis-server own-server devices"));
            assert!(lines[2].ends_with("--device-id=own-fixture"));
            assert!(
                manual.contains("own-server devices")
                    && manual.contains("cancel-enrollment")
                    && !manual.contains("own-server revoke-device")
            );
            let caused = sentence(
                ErrorCode::CommitApplied,
                lang,
                "invite_manual:install:hello-qa [invite] device registry transaction busy",
            );
            assert!(caused.contains("--device-id=hello-qa"));
            assert!(!caused.contains("device registry transaction busy"));
            assert!(!caused.contains("--device-id=hello-qa [invite]"));
        }
    }
    use crate::error::ErrorCode;

    #[test]
    fn stages_are_stable_and_localized() {
        assert_eq!(Stage::Connecting as i32, 0);
        assert_eq!(Stage::Enrolling as i32, 4);
        assert_eq!(
            stage_title(Stage::Configuring, Lang::Ru),
            "Настраиваем защиту"
        );
        assert_eq!(
            stage_title(Stage::Checking, Lang::En),
            "Checking the server"
        );
        assert_eq!(
            stage_title(Stage::Enrolling, Lang::En),
            "Connecting this device"
        );
        let es = Lang::parse("es").unwrap();
        for (stage, title) in [
            (Stage::Connecting, "Conectando"),
            (Stage::Checking, "Comprobando el servidor"),
            (Stage::Installing, "Instalando"),
            (Stage::Configuring, "Configurando la protección"),
            (Stage::Enrolling, "Conectando este dispositivo"),
        ] {
            assert_eq!(stage_title(stage, es), title);
        }
    }

    #[test]
    fn user_sentences_name_the_next_step() {
        let codes = [
            ErrorCode::EmptyHost,
            ErrorCode::BadPort,
            ErrorCode::EmptyUser,
            ErrorCode::AuthMissing,
            ErrorCode::AuthAmbiguous,
            ErrorCode::KeyInvalid,
            ErrorCode::KeyEncrypted,
            ErrorCode::KeyPassphrase,
            ErrorCode::KeyUnsupported,
            ErrorCode::HostKeyRejected,
            ErrorCode::HostKeyMismatch,
            ErrorCode::HostKeyUnconfirmed,
            ErrorCode::HostKeyCertificate,
            ErrorCode::ConnectFailed,
            ErrorCode::AuthFailed,
            ErrorCode::SudoRequired,
            ErrorCode::SudoPasswordRequired,
            ErrorCode::SudoFailed,
            ErrorCode::OsUnsupported,
            ErrorCode::ArchUnsupported,
            ErrorCode::SystemdRequired,
            ErrorCode::DiskFull,
            ErrorCode::PortBusy,
            ErrorCode::UdpPortBusy,
            ErrorCode::ToolMissing,
            ErrorCode::PackagesUnavailable,
            ErrorCode::ExistingChoiceRequired,
            ErrorCode::ExistingCancelled,
            ErrorCode::UnmanagedInstall,
            ErrorCode::PackageInvalid,
            ErrorCode::PackageSignature,
            ErrorCode::PackageArch,
            ErrorCode::RemoteFailed,
            ErrorCode::RollbackFailed,
            ErrorCode::UpdateRollbackFailed,
            ErrorCode::ForeignJournal,
            ErrorCode::UfwSshNotAllowed,
            ErrorCode::UpdateRegistryIncompatible,
            ErrorCode::RegistryMaintenanceUnavailable,
            ErrorCode::UpdateProfileChanged,
            ErrorCode::LegacyJournal,
            ErrorCode::CommitApplied,
            ErrorCode::StateRecoveryFailed,
            ErrorCode::Busy,
            ErrorCode::RunSuperseded,
            ErrorCode::CommitTimeout,
            ErrorCode::EnrollFailed,
            ErrorCode::AuthorityNotReady,
            ErrorCode::ConfirmationRequired,
            ErrorCode::PasswordInvalid,
            ErrorCode::Internal,
        ];
        for code in codes {
            assert_eq!(ErrorCode::parse(code.as_str()), Some(code));
            let ru = sentence(code, Lang::Ru, "");
            let en = sentence(code, Lang::En, "");
            assert!(!ru.is_empty(), "{}", code.as_str());
            assert!(!en.is_empty(), "{}", code.as_str());
            assert_ne!(ru, en, "{}", code.as_str());
            let es = sentence(code, Lang::parse("es").expect("Spanish is supported"), "");
            assert_ne!(es, en, "{}", code.as_str());
            assert_ne!(es, ru, "{}", code.as_str());
            assert!(!es.contains("AEGIS"), "{es}");
        }
        assert_eq!(
            sentence(ErrorCode::BadPort, Lang::Ru, ""),
            "Порт — число от 1 до 65535. Порты SSH, защиты и подключения устройств должны различаться."
        );
        assert_eq!(
            sentence(ErrorCode::HostKeyMismatch, Lang::Ru, ""),
            "Отпечаток ключа сервера не совпадает с сохранённым. Подключение остановлено."
        );
        assert_eq!(
            sentence(ErrorCode::DiskFull, Lang::En, ""),
            "The server does not have enough free disk. It needs at least 1 GiB."
        );
        assert_eq!(
            sentence(ErrorCode::ExistingChoiceRequired, Lang::En, ""),
            "Frivane is already installed. Choose update, or leave it as it is."
        );
        assert_eq!(
            sentence(ErrorCode::EnrollFailed, Lang::En, ""),
            "This device could not be connected."
        );
        assert_eq!(
            sentence(ErrorCode::AuthorityNotReady, Lang::En, ""),
            "The server did not answer in time. No invitation was issued; try again."
        );
        assert_eq!(
            sentence(ErrorCode::AuthorityNotReady, Lang::Ru, ""),
            "Сервер не ответил вовремя. Приглашение не создавалось. Повторите попытку."
        );
        assert_eq!(
            sentence(ErrorCode::EmptyHost, Lang::Ru, "detail"),
            "Укажите адрес сервера. detail"
        );
        assert_eq!(
            sentence(ErrorCode::UpdateRollbackFailed, Lang::En, ""),
            "The update did not apply. The previous server is still installed, but it could not be started."
        );
        assert_eq!(
            sentence(ErrorCode::UpdateRollbackFailed, Lang::Ru, ""),
            "Обновление не применилось. Прежний сервер остался установленным, но запустить его снова не удалось."
        );
        assert_ne!(
            sentence(ErrorCode::UpdateRollbackFailed, Lang::En, ""),
            sentence(ErrorCode::RollbackFailed, Lang::En, "")
        );
        let foreign_en = sentence(ErrorCode::ForeignJournal, Lang::En, "");
        let foreign_ru = sentence(ErrorCode::ForeignJournal, Lang::Ru, "");
        assert_ne!(foreign_en, foreign_ru);
        assert!(!foreign_en.is_empty() && !foreign_ru.is_empty());
    }

    #[test]
    fn busy_and_state_recovery_are_typed_and_never_say_installed() {
        assert_eq!(ErrorCode::parse("busy"), Some(ErrorCode::Busy));
        assert_eq!(
            ErrorCode::parse("state_recovery_failed"),
            Some(ErrorCode::StateRecoveryFailed)
        );
        assert_eq!(ErrorCode::Busy.as_str(), "busy");
        assert_eq!(
            ErrorCode::StateRecoveryFailed.as_str(),
            "state_recovery_failed"
        );
        assert_eq!(
            sentence(ErrorCode::Busy, Lang::Ru, ""),
            "На сервере уже идёт установка, обновление или удаление Frivane. Подождите до 10 минут и повторите попытку."
        );
        assert_eq!(
            sentence(ErrorCode::Busy, Lang::En, ""),
            "A Frivane install, update or removal is already running on the server. Wait up to 10 minutes and try again."
        );
        for lang in [Lang::Ru, Lang::En] {
            let recovery = sentence(ErrorCode::StateRecoveryFailed, lang, "");
            assert_ne!(recovery, sentence(ErrorCode::CommitApplied, lang, ""));
            for applied in ["применены", "already applied", "установлен.", "installed."]
            {
                assert!(!recovery.contains(applied), "{recovery}");
            }
        }
        assert_eq!(
            ErrorCode::parse("run_superseded"),
            Some(ErrorCode::RunSuperseded)
        );
        for lang in [Lang::Ru, Lang::En] {
            let superseded = sentence(ErrorCode::RunSuperseded, lang, "");
            assert!(!superseded.contains("установлен."), "{superseded}");
            assert!(!superseded.contains("installed."), "{superseded}");
        }
        assert!(sentence(ErrorCode::StateRecoveryFailed, Lang::En, "").contains("was not applied"));
        assert!(sentence(ErrorCode::StateRecoveryFailed, Lang::Ru, "").contains("не применялось"));
    }

    #[test]
    fn ufw_refusal_preserves_action_in_both_languages() {
        for lang in [Lang::Ru, Lang::En] {
            let message = sentence(ErrorCode::UfwSshNotAllowed, lang, "ufw allow 2222/tcp");
            assert!(message.contains("ufw allow 2222/tcp"));
        }
    }
}

#[cfg(test)]
#[path = "text_spanish_tests.rs"]
mod spanish_tests;
