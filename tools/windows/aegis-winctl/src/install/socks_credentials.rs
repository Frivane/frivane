//! Explicit local disclosure and password-free upgrade notifications.
use super::*;
use std::io::IsTerminal;

#[derive(Serialize)]
pub(super) struct Notice {
    pub(super) rfc1929_enabled: bool,
    pub(super) config_path: String,
    pub(super) message: String,
}

fn credential(settings: &Settings) -> Result<(&str, &str), WinctlError> {
    if settings.windows_tunnel.is_some() {
        return Err(invalid("packet tunnel has no managed SOCKS credential"));
    }
    let user = settings.socks.auth_user.as_deref().unwrap_or("aegis");
    let password = settings.socks.auth_token.as_deref().ok_or_else(|| {
        invalid("managed SOCKS authentication is required; upgrade refuses no-auth output")
    })?;
    if !(1..=255).contains(&user.len()) || !(1..=255).contains(&password.len()) {
        return Err(invalid("managed SOCKS credential length rejected"));
    }
    Ok((user, password))
}

fn notice(old: &Settings, next: &Settings, config: &Path) -> Result<Option<Notice>, WinctlError> {
    if old.windows_tunnel.is_some() {
        return Ok(None);
    }
    let (user, password) = credential(next)?;
    if let Some(previous) = old.socks.auth_token.as_deref() {
        if password != previous || user != old.socks.auth_user.as_deref().unwrap_or("aegis") {
            return Err(invalid(
                "upgrade must preserve the existing SOCKS credential",
            ));
        }
        return Ok(None);
    }
    if password.len() != 64 || !password.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(
            "no-auth migration requires a fresh 256-bit SOCKS password",
        ));
    }
    let config_path = config.to_string_lossy().into_owned();
    Ok(Some(Notice {
        rfc1929_enabled: true,
        message: format!(
            "SOCKS теперь с паролем (RFC1929). Конфиг и учётные данные: {config_path}. \
             Обновите SOCKS username/password в программах-потребителях. \
             Явный локальный просмотр: aegis-winctl client show-socks-credentials --root <install-root>. \
             Пароль в уведомлениях и логах не выводится."
        ),
        config_path,
    }))
}

/// Persist the sanitized receipt/log BEFORE switching the service. Failure in
/// credential preparation or either write cannot activate a no-auth successor.
pub(super) fn finish_upgrade(
    old: &Settings,
    next: &Settings,
    config: &Path,
    persist: impl FnOnce(Option<&Notice>) -> Result<(), WinctlError>,
    switch: impl FnOnce() -> Result<Value, WinctlError>,
) -> Result<Value, WinctlError> {
    let notice = notice(old, next, config)?;
    persist(notice.as_ref())?;
    let mut result = switch()?;
    if let Some(notice) = notice {
        result["socks_authentication"] = serde_json::to_value(notice)?;
    }
    Ok(result)
}

pub(super) fn persist_migration(
    notice: Option<&Notice>,
    mut write: impl FnMut(&str, &[u8]) -> Result<(), WinctlError>,
) -> Result<(), WinctlError> {
    let receipt = json!({"schema":"aegis_windows_upgrade_v1","phase":"prepared",
        "socks_authentication":notice});
    write("upgrade.json", &serde_json::to_vec_pretty(&receipt)?)?;
    if let Some(notice) = notice {
        write("install.log", notice.message.as_bytes())?;
    }
    Ok(())
}

pub(super) fn show(root: &Path) -> Result<Value, WinctlError> {
    if !std::io::stdout().is_terminal() {
        return Err(invalid(
            "credential disclosure requires an explicit local terminal; do not log it",
        ));
    }
    verify_installed(root)?;
    let config = root.join("config/aegis.toml");
    let raw = aegis_core::secret_file::read_config(&config, 4 * 1024 * 1024)?;
    let settings: Settings =
        toml::from_str(std::str::from_utf8(&raw).map_err(|_| invalid("config encoding rejected"))?)
            .map_err(|_| invalid("config parse rejected"))?;
    reveal(&settings, &config)
}

fn reveal(settings: &Settings, config: &Path) -> Result<Value, WinctlError> {
    let (username, password) = credential(settings)?;
    Ok(
        json!({"config":config,"username":username,"password":password,
        "warning":"Private local disclosure only. Do not save this output in logs."}),
    )
}

#[cfg(test)]
mod tests;
