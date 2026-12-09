use super::language::tr;
use aegis_desktop::model::{Service, Status, Step};

pub fn text(status: &Status) -> String {
    static VM: std::sync::OnceLock<aegis_vm_detect::Assessment> = std::sync::OnceLock::new();
    let mut text = base_text(status);
    if let Some(notice) = VM.get_or_init(aegis_vm_detect::detect).scope_notice() {
        text.push_str("\n\n");
        text.push_str(&notice);
    }
    text
}

fn base_text(status: &Status) -> String {
    if status.step == Step::Removing {
        return tr("Removal is pending. Choose Uninstall Frivane to retry. The original refusal must be resolved first.",
            "Удаление не завершено. Выберите «Удалить Frivane» для повтора. Сначала устраните причину исходного отказа.").to_owned();
    }
    if status.step == Step::Welcome {
        return super::welcome::text().to_owned();
    }
    let title = match status.service {
        Service::Running => tr(
            "Connected — client service is running.",
            "Подключено — служба клиента работает.",
        ),
        Service::Disconnected => tr("Disconnected", "Отключено"),
        Service::Busy => tr("Connection is changing…", "Состояние подключения меняется…"),
        Service::Unknown => tr(
            "Connection state is unknown",
            "Состояние подключения неизвестно",
        ),
    };
    format!("{}\n{}\n{}", title,
        tr("Disconnect keeps network protection enabled. Uninstall Frivane to restore ordinary networking.",
            "При отключении защита сети сохраняется. Для возврата обычной сети удалите Frivane."),
        if status.step == Step::Installed { "" } else { tr("Setup is pending. Choose Continue setup.", "Настройка не завершена. Выберите «Продолжить настройку».") })
}
