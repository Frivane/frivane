//! Explicit private setup; runtime config loading remains read-only.
use aegis_core::{secret_file, Settings};
use anyhow::{ensure, Context};
use std::{io, net::TcpListener, path::Path};
use toml_edit::{value, DocumentMut, Item, Table};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "socks_setup_tests.rs"]
mod tests;

fn prepare(settings: &mut Settings) -> anyhow::Result<Option<TcpListener>> {
    let reservation = aegis_core::local_socks_endpoint::reserve(&settings.socks)?;
    if settings.socks.auth_file.is_some() {
        super::configured_auth(&settings.socks)?;
    } else {
        aegis_core::managed_socks::prepare(&mut settings.socks)?;
    }
    if let Some(listener) = &reservation {
        settings.socks.listen = listener.local_addr()?;
    }
    Ok(reservation)
}

/// Atomic replacement keeps the old file intact on write failure. No secret
/// byte is ever staged in a file with ambient umask permissions.
fn replace_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = secret_file::trusted_parent(path)?;
    let leaf = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let temporary = parent.join(format!(".socks-{:032x}.tmp", rand::random::<u128>()));
    secret_file::write_private_new(&temporary, bytes)?;
    let result = std::fs::rename(&temporary, parent.join(leaf));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result?;
    secret_file::sync_directory(&parent)
}

fn put(table: &mut Table, key: &str, mut item: Item) {
    if let (Some(old), Some(new)) = (table.get(key).and_then(Item::as_value), item.as_value_mut()) {
        *new.decor_mut() = old.decor().clone();
    }
    table.insert(key, item);
}

pub(super) fn show_config(path: &Path, initialize: bool) -> anyhow::Result<()> {
    let raw = secret_file::read(path, 4 * 1024 * 1024).context("private SOCKS config refused")?;
    let text = std::str::from_utf8(&raw).context("config encoding invalid")?;
    let mut settings: Settings =
        toml::from_str(text).map_err(|_| anyhow::anyhow!("config parse invalid"))?;
    let _reservation = if initialize {
        let reservation = prepare(&mut settings)?;
        let mut document: DocumentMut = text
            .parse()
            .map_err(|_| anyhow::anyhow!("config parse invalid"))?;
        if !document.as_table().contains_key("socks") {
            document.insert("socks", Item::Table(Table::new()));
        }
        let table = document["socks"]
            .as_table_mut()
            .context("invalid SOCKS table")?;
        put(table, "listen", value(settings.socks.listen.to_string()));
        if let Some(password) = &settings.socks.auth_token {
            put(table, "auth_token", value(password.as_str()));
            put(
                table,
                "auth_user",
                value(settings.socks.auth_user.as_deref().unwrap_or("aegis")),
            );
        }
        let updated = Zeroizing::new(document.to_string());
        if updated.as_bytes() != raw.as_slice() {
            replace_private(path, updated.as_bytes())?;
        }
        reservation
    } else {
        None
    };
    let auth = super::configured_auth(&settings.socks)?;
    ensure!(settings.socks.listen.port() != 0, super::PORT_REQUIRED);
    super::print_credentials(
        Some(settings.socks.listen),
        &auth.expected_user,
        &auth.expected_password,
    );
    Ok(())
}

pub(crate) fn backup(source: &Path, destination: &Path) -> io::Result<()> {
    let bytes = secret_file::read_config(source, 4 * 1024 * 1024)?;
    secret_file::write_private_new(destination, &bytes)
}

pub(crate) fn load_settings(path: &Path) -> Result<Settings, String> {
    let raw = secret_file::read_config(path, 4 * 1024 * 1024)
        .map_err(|_| "read config refused".to_string())?;
    let text = std::str::from_utf8(&raw).map_err(|_| "config encoding invalid".to_string())?;
    toml::from_str(text).map_err(|_| "config parse invalid".to_string())
}

pub(crate) fn publish_switch(
    path: &Path,
    settings: &mut Settings,
    socks_only: bool,
    steps: &mut Vec<String>,
) -> Result<(), String> {
    let _reservation = if socks_only {
        prepare(settings).map_err(|_| {
            "SOCKS setup refused; check the private credentials and loopback endpoint".to_string()
        })?
    } else {
        None
    };
    let bytes = Zeroizing::new(
        toml::to_string(settings).map_err(|_| "config serialization failed".to_string())?,
    );
    replace_private(path, bytes.as_bytes())
        .map_err(|_| "private config publication failed".to_string())?;
    if socks_only {
        steps.push(format!(
            "SOCKS endpoint {}; username/password required: run aegis-client socks-credentials --config <config-path> and update the browser proxy settings",
            settings.socks.listen
        ));
    }
    Ok(())
}
