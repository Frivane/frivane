//! Допуск перед включением и ограниченное восстановление после fw4.
use crate::{commands, quiet, Result, GATEWAY};
use std::process::Command;
use std::time::Duration;

/// Applet BusyBox из базовой системы OpenWrt.
const SYNC: &str = "/bin/sync";

pub fn enable() -> Result<()> {
    enable_with(quiet)
}

fn enable_with(mut run: impl FnMut(&str, &[&str]) -> Result<()>) -> Result<()> {
    // До допуска нет ни записи UCI, ни установки правил, ни запуска службы.
    run(GATEWAY, &["admit"]).map_err(|_| {
        concat!(
            "Enabling was rejected before any changes. Turn off acceleration: ",
            "uci set firewall.@defaults[0].flow_offloading=0; ",
            "uci set firewall.@defaults[0].flow_offloading_hw=0; uci commit firewall. ",
            "Disable the separate accelerators. Then reboot the router: ",
            "connections opened BEFORE protection was enabled must be broken.\n",
            "Включение отвергнуто до изменений. Выключите ускорение: ",
            "uci set firewall.@defaults[0].flow_offloading=0; ",
            "uci set firewall.@defaults[0].flow_offloading_hw=0; uci commit firewall. ",
            "Отключите отдельные ускорители. Затем перезагрузите роутер: ",
            "соединения, открытые ДО включения защиты, должны быть разорваны."
        )
    })?;
    eprintln!("If acceleration was active before, reboot the router before turning protection on to break the old connections.\nЕсли ранее работало ускорение, до включения защиты нужна перезагрузка роутера для разрыва прежних соединений.");
    run("/sbin/uci", &["set", "aegis.main.enabled=1"])?;
    run("/sbin/uci", &["commit", "aegis"])?;
    // Состояние включения должно пережить обрыв питания сразу после команды.
    run(SYNC, &[])?;
    run("/etc/init.d/aegis", &["start"])
}

/// Возвращает дому прямой выход. Вызывается только явной командой человека.
pub fn disable() -> Result<()> {
    disable_with(quiet, crate::package::protection_open)
}

fn disable_with(
    mut run: impl FnMut(&str, &[&str]) -> Result<()>,
    open: impl FnOnce() -> Result<bool>,
) -> Result<()> {
    // Сначала автозапуск: иначе hotplug или fw4 поднимут службу между шагами.
    run("/sbin/uci", &["set", "aegis.main.enabled=0"])?;
    run("/sbin/uci", &["commit", "aegis"])?;
    run(SYNC, &[])?;
    run("/etc/init.d/aegis", &["stop"])?;
    // Обрыв до этого шага оставляет запрет; команду можно повторить.
    run(GATEWAY, &["remove"])?;
    if !open()? {
        return Err(
            "The service is off, but removal of the block is not confirmed. Repeat the command.\nСлужба выключена, но снятие запрета не подтверждено. Повторите команду.".into(),
        );
    }
    eprintln!("Protection is off: home devices reach the internet directly.\nЗащита выключена: домашние устройства выходят в интернет напрямую.");
    Ok(())
}

pub fn recover() -> Result<()> {
    // fw4 удерживает свой lock. apply не вызывает fw4 reload/start/stop.
    // Одна попытка: deadline включает gateway lock, проверки и активацию.
    let mut command = Command::new(GATEWAY);
    command.arg("apply");
    if let Err(error) = commands::execute(command, Duration::from_secs(60), 8192) {
        // Внешний timeout мог прервать проверку после установки capture.
        // Независимое закрытие не читает netifd или конфигурацию клиента.
        let mut close = Command::new(GATEWAY);
        close.arg("seal");
        commands::execute(close, Duration::from_secs(60), 8192).map_err(|_| {
            "Recovery and the repeated close both failed; nft on the router needs checking.\nВосстановление и повторное закрытие отказали; требуется проверка nft на роутере."
        })?;
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/admission.rs"]
mod tests;
