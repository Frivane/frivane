//! Fleet menu text in all supported system languages.
use super::{lang, Lang};

#[derive(Clone, Copy)]
pub enum Text {
    Approval,
    PasteAddresses,
    UpdateList,
    Help,
    Paste,
    ChooseFile,
    Cancel,
    Applied,
    Refused,
    AppliedHelp,
    RefusedHelp,
}

pub fn text(key: Text) -> &'static str {
    let (en, ru, es) = match key {
        Text::Approval => ("AEGIS will install or update this Mac's trusted VPN server fleet. Type an administrator password only if you started this.", "AEGIS установит или обновит доверенный флот VPN-серверов этого Mac. Вводите пароль администратора, только если вы сами начали это.", "AEGIS instalará o actualizará la flota de servidores VPN de confianza de este Mac. Introduzca la contraseña de administrador solo si usted inició esta acción."),
        Text::PasteAddresses => ("Paste New Addresses…", "Вставить новые адреса…", "Pegar nuevas direcciones…"),
        Text::UpdateList => ("Update Server List…", "Обновить список серверов…", "Actualizar lista de servidores…"),
        Text::Help => ("Disconnect the tunnel, then paste the recovery envelope you received or choose its file. The next connection will use the new list.", "Отключите туннель, затем вставьте полученный резервный конверт или выберите его файл. Следующее подключение использует новый список.", "Desconecte el túnel y pegue el sobre de recuperación recibido o elija su archivo. La próxima conexión usará la nueva lista."),
        Text::Paste => ("Paste", "Вставить", "Pegar"),
        Text::ChooseFile => ("Choose File…", "Выбрать файл…", "Elegir archivo…"),
        Text::Cancel => ("Cancel", "Отменить", "Cancelar"),
        Text::Applied => ("Server List Updated", "Список серверов обновлён", "Lista de servidores actualizada"),
        Text::Refused => ("Update Not Confirmed", "Обновление не подтверждено", "Actualización no confirmada"),
        Text::AppliedHelp => ("The new list is saved. You can connect now.", "Новый список сохранён. Теперь можно подключиться.", "La nueva lista está guardada. Ya puede conectarse."),
        Text::RefusedHelp => ("AEGIS could not confirm the update. Disconnect and retry the same file or envelope. If it is rejected again, check it with the sender. For a first installation, ask for the fleet setup file.", "AEGIS не подтвердил обновление. Отключите туннель и повторите тот же файл или конверт. При повторном отказе проверьте его у отправителя. Для первой установки запросите файл установки флота.", "AEGIS no pudo confirmar la actualización. Desconecte y vuelva a usar el mismo archivo o sobre. Si se rechaza otra vez, compruébelo con el remitente. Para la primera instalación, pida el archivo de configuración de la flota."),
    };
    match lang() {
        Lang::En => en,
        Lang::Ru => ru,
        Lang::Es => es,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paste_addresses_is_localized_in_every_menu_language() {
        for (language, expected) in [
            (Lang::En, "Paste New Addresses…"),
            (Lang::Ru, "Вставить новые адреса…"),
            (Lang::Es, "Pegar nuevas direcciones…"),
        ] {
            assert_eq!(
                super::super::with(language, || text(Text::PasteAddresses)),
                expected
            );
        }
    }
}
