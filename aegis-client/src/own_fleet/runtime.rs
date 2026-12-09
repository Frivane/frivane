use super::{ca_digest, template::validate_template, State};
use aegis_core::{own_fleet::Server, RelaySettings};
use anyhow::{ensure, Context, Result};
use std::path::{Path, PathBuf};

fn directory(settings: &RelaySettings) -> Result<&Path> {
    settings
        .inner_tls
        .as_ref()
        .context("fleet requires device TLS")?
        .key
        .parent()
        .context("fleet identity directory missing")
}

pub fn load(settings: &RelaySettings, now: u64) -> Result<Option<State>> {
    let Some(_) = &settings.inner_tls else {
        return Ok(None);
    };
    let state = super::read(directory(settings)?)?;
    if let Some(state) = &state {
        state.verify(now)?;
        validate_template(settings)?;
    }
    Ok(state)
}

fn anchor(directory: &Path, installed: &Path, pin: &str) -> Result<PathBuf> {
    let pem = crate::public_profile_file::read_public(installed)?;
    if ca_digest(&pem)? == pin {
        return Ok(installed.to_owned());
    }
    // Extra roots are local owner-delivered material. Discovery cannot invent
    // a filename: the canonical digest comes only from the verified manifest.
    let path = directory.join(format!("fleet-ca-{pin}.pem"));
    let pem = crate::protected_identity_file::read_private(&path)?;
    ensure!(ca_digest(&pem)? == pin, "fleet CA pin rejected");
    Ok(path)
}

/// The caller must pass a member of its verified, current Fleet. Projection
/// preserves the carrier order and device key; the immutable bundle stays intact.
pub fn project(settings: &RelaySettings, server: &Server) -> Result<RelaySettings> {
    validate_template(settings)?;
    ensure!(
        server.role.is_direct(),
        "fleet first hop requires resolved exit identity"
    );
    let directory = directory(settings)?;
    let identity = settings
        .inner_tls
        .as_ref()
        .context("fleet requires device TLS")?;
    let mut selected = settings.clone();
    selected.ca_cert = Some(anchor(
        directory,
        settings
            .ca_cert
            .as_deref()
            .context("fleet outer CA missing")?,
        &server.outer_ca_sha256,
    )?);
    let inner_ca = anchor(directory, &identity.server_ca, &server.inner_ca_sha256)?;
    let inner = selected
        .inner_tls
        .as_mut()
        .context("fleet device TLS missing")?;
    inner.server_ca = inner_ca;
    inner.server_name = server.inner_server_name.clone();
    if settings.ech_config_list.is_some() || settings.ech_config_list_base64.is_some() {
        ensure!(
            settings.server_name == server.outer_server_name,
            "fleet ECH authority changed"
        );
    }
    selected.server = server.relay.to_string();
    selected.server_name = server.outer_server_name.clone();
    if settings.masque_server.is_some() {
        selected.masque_server = Some(selected.server.clone());
    }
    if settings.masque_server.is_some() || settings.masque_server_name.is_some() {
        selected.masque_server_name = Some(selected.server_name.clone());
    }
    if let Some(ca) = &settings.masque_ca_cert {
        selected.masque_ca_cert = Some(anchor(directory, ca, &server.outer_ca_sha256)?);
    }
    for endpoint in &mut selected.endpoints {
        endpoint.server = selected.server.clone();
        endpoint.server_name = selected.server_name.clone();
        if endpoint.masque_server.is_some() {
            endpoint.masque_server = Some(selected.server.clone());
        }
        if endpoint.masque_server.is_some() || endpoint.masque_server_name.is_some() {
            endpoint.masque_server_name = Some(selected.server_name.clone());
        }
    }
    selected
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    Ok(selected)
}

pub fn remember(settings: &RelaySettings, now: u64) -> Result<()> {
    let Some(_) = &settings.inner_tls else {
        return Ok(());
    };
    super::store::mutate_if_installed(directory(settings)?, |state| {
        // Read, validate and resolve membership under one mutation lock.
        // Concurrent authentications cannot race a reader against publication.
        validate_template(settings)?;
        let fleet = state.verify(now)?;
        let id = &fleet
            .connection_plan(now)?
            .into_iter()
            .find(|server| {
                server.relay.to_string() == settings.server
                    && server.outer_server_name == settings.server_name
            })
            .context("authenticated server no longer belongs to fleet")?
            .id;
        if state.preferred.as_deref() == Some(id.as_str()) {
            return Ok(false);
        }
        state.succeeded(id, now)?;
        Ok(true)
    })
}

pub fn update(settings: &RelaySettings, bytes: &[u8], now: u64) -> Result<()> {
    super::mutate(directory(settings)?, |state| state.update(bytes, now))
}

/// Keep directory locks and durable filesystem I/O off runtime workers.
pub async fn remember_async(settings: RelaySettings, now: u64) -> Result<()> {
    tokio::task::spawn_blocking(move || remember(&settings, now))
        .await
        .context("fleet preference writer unavailable")?
}

/// Admission and publication run together on a blocking worker.
pub async fn update_async(settings: RelaySettings, bytes: Vec<u8>, now: u64) -> Result<()> {
    tokio::task::spawn_blocking(move || update(&settings, &bytes, now))
        .await
        .context("fleet update writer unavailable")?
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
