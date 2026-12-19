use super::language::{tr, tr3};
use aegis_desktop::model::{Service, Status, Step};

pub fn text(status: &Status) -> String {
    static VM: std::sync::OnceLock<aegis_vm_detect::Assessment> = std::sync::OnceLock::new();
    let mut text = base_text(status);
    if status.step == Step::Installed {
        text.push_str(&super::connection::summary(
            status.connection_status_v1.as_ref(),
            3,
        ));
    }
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
        Service::Running => tr3(
            "Client service is running.",
            "Служба клиента работает.",
            "El servicio está activo.",
        ),
        Service::Disconnected => tr3("Disconnected", "Отключено", "Desconectado"),
        Service::Busy => tr3(
            "Connection is changing…",
            "Состояние подключения меняется…",
            "Cambiando la conexión…",
        ),
        Service::Unknown => tr3(
            "Connection state is unknown",
            "Состояние подключения неизвестно",
            "Estado de conexión desconocido",
        ),
    };
    format!("{}\n{}\n{}", title,
        tr("Disconnect keeps network protection enabled. Uninstall Frivane to restore ordinary networking.",
            "При отключении защита сети сохраняется. Для возврата обычной сети удалите Frivane."),
        if status.step == Step::Installed { "" } else { tr("Setup is pending. Choose Continue setup.", "Настройка не завершена. Выберите «Продолжить настройку».") })
}
