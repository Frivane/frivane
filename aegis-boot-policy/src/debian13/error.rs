//! Типизированные отказы без содержимого конфигурации и сырых errno.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Error {
    pub code: String,
    pub action: String,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn refuse(code: &'static str) -> Error {
    let (action, message) = match code {
        "root_required" => ("run_on_authorized_disposable_root_stand", "Нужен разрешённый одноразовый стенд с root внутри."),
        "cloud_init_present" => ("purge_cloud_init_then_reboot", "Полный режим Debian 13 требует удалить cloud-init вместе с остатками и перезагрузиться: sudo apt purge cloud-init && sudo rm -rf /etc/cloud /var/lib/cloud && sudo reboot."),
        "framework_modules_unreviewed" | "framework_inventory_unreviewed" => ("review_local_initramfs_configuration", "Конфигурация или хук initramfs не входит в проверенный профиль. Защита сохраняется."),
        "reboot_evidence_required" => ("collect_before_then_reboot_and_collect_after", "Смена загрузки после подготовки не доказана."),
        "distribution_unreviewed" | "kernel_unreviewed" | "package_unreviewed" => ("collect_and_review_distribution_profile", "Этот набор дистрибутива, ядра или пакетов ещё не просмотрен."),
        "archive_role_unreviewed" | "archive_module_unreviewed" => ("collect_and_review_archive_roles", "В архиве есть роль, которая не входит в закрытый профиль."),
        "archive_network_role" => ("regenerate_with_reviewed_local_only_factory", "В архиве найдена сетевая роль. Полный режим не допускается."),
        "unsupported_platform" => ("use_debian13_amd64_stand", "Нужен профиль Debian 13 amd64 на Linux."),
        "policy_cloud_preparation_forbidden" => ("purge_cloud_init_then_reboot", "Для Debian 13 подготовка с сохранённым cloud-init не поддерживается. Выполните apt purge cloud-init и обычную перезагрузку, затем apply."),
        "policy_classic_preparation_unsupported" => ("use_apply_after_purge", "Команды prepare-classic и restore-classic на Debian 13 ничего не меняют. После apt purge cloud-init и обычной перезагрузки выполните apply. Обычный образ возвращают rollback или uninstall."),
        "policy_explicit_inverse_required" => ("rollback_or_uninstall_before_kernel_update", "Профиль Debian 13 требует явного rollback/uninstall перед сменой ядра или пересборкой initramfs."),
        "policy_reboot_after_purge_required" => ("reboot_after_purge", "Перед apply на Debian 13 нужна обычная перезагрузка после apt purge cloud-init и последней пакетной операции."),
        "policy_reboot_required" => ("reboot_then_verify_boot", "Политика подготовлена, но новая загрузка ещё не подтверждена. Выполните обычную перезагрузку и verify --boot."),
        "policy_boot_identity" => ("boot_verified_policy_image", "Не подтверждено, что система загружена с текущим проверенным образом Debian. Защита сохраняется."),
        "policy_phase" | "policy_inverse_incomplete" => ("resume_inverse_or_apply", "Транзакция загрузочной политики не завершена. Защита сохраняется; продолжите прежний обратный ход либо apply."),
        "arguments" => ("read_debian13_command_help", "Проверьте аргументы команды профиля Debian."),
        _ => ("retain_protection_and_collect_facts", "Проверка не завершена. Защита сохраняется; нужна квитанция фактов."),
    };
    Error {
        code: code.into(),
        action: action.into(),
        message: message.into(),
    }
}

// Used on every target: the snapshot edition tables (editions, libc_editions) are
// validated wherever sources.rs is built, including Android JNI and macOS.
pub(crate) fn need(value: bool, code: &'static str) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(refuse(code))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}
