//! Owner control plane: pinned SSH to the installed signed Rust server, no scripts.
use crate::{
    error::{ErrorCode, ProvisionError},
    hostkey,
    identity::decode_identity,
    secret::SecretString,
    ssh::{self, PreparedCommand, Session},
    text::Lang,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use zeroize::Zeroizing;

const SERVER: &str = "/opt/aegis-own/bin/aegis-server";
pub(crate) const SCHEMA: &str = "aegis.own-server.lifecycle.v1";

pub struct OwnerRequest {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub fingerprint: String,
    pub password: Option<SecretString>,
    pub identity_pem: Option<SecretString>,
    pub passphrase: Option<SecretString>,
    pub lang: Lang,
}

pub enum OwnerAction {
    ConfigureCertificateRenewal { defer_start: bool },
    Status,
    Devices,
    NameDevice { device_id: String, name: String },
    RevokeDevice(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateNotice {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<aegis_own_server_policy::certificate_time::Kind>,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub seconds_left: u64,
    pub state: String,
    pub action_required: bool,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
pub enum OwnerReply {
    #[serde(rename = "configure-certificate-renewal")]
    ConfigureCertificateRenewal {
        schema: String,
        enabled: bool,
        installed_acceptance: bool,
    },
    #[serde(rename = "devices")]
    Devices {
        schema: String,
        registry_generation: u64,
        devices: Vec<crate::DeviceSummary>,
        installed_acceptance: bool,
    },
    #[serde(rename = "name-device")]
    NameDevice {
        schema: String,
        device_id: String,
        name: String,
        installed_acceptance: bool,
    },
    #[serde(rename = "status")]
    Status {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_time_policy: Option<String>,
        #[serde(default)]
        package_version: Option<aegis_own_server_policy::version::PackageVersionStatus>,
        schema: String,
        observed_at_unix_secs: u64,
        certificate_action_required: bool,
        certificates: Vec<CertificateNotice>,
        installed_acceptance: bool,
    },
    #[serde(rename = "revoke-device")]
    RevokeDevice {
        schema: String,
        device_id: String,
        revoked: bool,
        registry_generation: u64,
        software_enforcement_bound_ms: u64,
        live_sessions_confirmed: bool,
        installed_acceptance: bool,
    },
}

struct Credentials {
    password: Option<SecretString>,
    key: Option<SecretString>,
    passphrase: Option<SecretString>,
}

fn failed(request: &OwnerRequest, detail: &str) -> ProvisionError {
    ProvisionError::new(ErrorCode::RemoteFailed, detail, request.lang)
}

pub async fn owner_lifecycle(
    request: &mut OwnerRequest,
    action: OwnerAction,
) -> Result<OwnerReply, ProvisionError> {
    let secrets = Credentials {
        password: request.password.take(),
        key: request.identity_pem.take(),
        passphrase: request.passphrase.take(),
    };
    validate(request, &action, &secrets)?;
    let pinned = hostkey::pinned_host_key(Some(&request.fingerprint), request.lang)?;
    if pinned.is_none() {
        return Err(failed(request, "known SSH host key required"));
    }
    let mut session =
        Session::connect(&request.host, request.port, pinned, None, request.lang).await?;
    let result = drive(&mut session, request, &action, &secrets).await;
    session.close().await;
    result
}

fn validate(
    request: &OwnerRequest,
    action: &OwnerAction,
    secrets: &Credentials,
) -> Result<(), ProvisionError> {
    if request.host.is_empty()
        || request.host.len() > 253
        || request.port == 0
        || !request
            .host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b))
        || request.user.is_empty()
        || request.user.len() > 32
        || !request
            .user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(failed(request, "invalid owner connection"));
    }
    if let OwnerAction::RevokeDevice(id) = action {
        if !crate::profile::device_id_ok(id) {
            return Err(failed(request, "invalid revocation device identifier"));
        }
    }
    if let OwnerAction::NameDevice { device_id, name } = action {
        if !crate::profile::device_id_ok(device_id) || !crate::lifecycle_devices::name_ok(name) {
            return Err(failed(request, "invalid device label"));
        }
    }
    if secrets.key.is_none() && secrets.password.is_none() {
        return Err(ProvisionError::new(
            ErrorCode::AuthMissing,
            "",
            request.lang,
        ));
    }
    if secrets
        .password
        .as_ref()
        .is_some_and(|p| p.expose().is_empty() || p.expose().len() > 4096)
        || (secrets.passphrase.is_some() && secrets.key.is_none())
    {
        return Err(ProvisionError::new(
            ErrorCode::PasswordInvalid,
            "owner authentication",
            request.lang,
        ));
    }
    Ok(())
}

async fn drive(
    session: &mut Session,
    request: &OwnerRequest,
    action: &OwnerAction,
    secrets: &Credentials,
) -> Result<OwnerReply, ProvisionError> {
    if let Some(key) = &secrets.key {
        let key = decode_identity(
            key.expose(),
            secrets.passphrase.as_ref().map(|p| p.expose()),
            request.lang,
        )?;
        session.auth_key(&request.user, key).await?;
    } else {
        session
            .auth_password(&request.user, secrets.password.as_ref().unwrap().expose())
            .await?;
    }
    execute_authenticated(
        session,
        &request.user,
        action,
        secrets.password.as_ref().map(|p| p.expose()),
        request.lang,
    )
    .await
}

pub(crate) async fn execute_authenticated(
    session: &mut Session,
    user: &str,
    action: &OwnerAction,
    password: Option<&str>,
    lang: Lang,
) -> Result<OwnerReply, ProvisionError> {
    let prepared = prepare_command(user, action, password, lang)?;
    let output = session
        .exec(&prepared.command, &prepared.stdin, Duration::from_secs(45))
        .await?;
    if output.status != 0 {
        return Err(ProvisionError::new(
            ErrorCode::RemoteFailed,
            "lifecycle action refused or unsupported; update signed package if needed",
            lang,
        ));
    }
    parse_reply(&output.stdout, action).map_err(|_| {
        ProvisionError::new(
            ErrorCode::RemoteFailed,
            "invalid lifecycle acknowledgement",
            lang,
        )
    })
}

fn prepare_command(
    user: &str,
    action: &OwnerAction,
    password: Option<&str>,
    lang: Lang,
) -> Result<PreparedCommand, ProvisionError> {
    let mut command = format!("{SERVER} own-server");
    match action {
        OwnerAction::ConfigureCertificateRenewal { defer_start } => {
            command.push_str(" configure-certificate-renewal");
            if *defer_start {
                command.push_str(" --defer-start");
            }
        }
        OwnerAction::Status => command.push_str(" status"),
        OwnerAction::Devices => command.push_str(" devices"),
        OwnerAction::NameDevice { device_id, name } => {
            if !crate::profile::device_id_ok(device_id) || !crate::lifecycle_devices::name_ok(name)
            {
                return Err(ProvisionError::new(
                    ErrorCode::RemoteFailed,
                    "device label",
                    lang,
                ));
            }
            command.push_str(&format!(
                " name-device --device-id {} --name {}",
                ssh::shell_quote(device_id)?,
                ssh::shell_quote(name)?
            ));
        }
        OwnerAction::RevokeDevice(id) => {
            if !crate::profile::device_id_ok(id) {
                return Err(ProvisionError::new(
                    ErrorCode::RemoteFailed,
                    "device-id",
                    lang,
                ));
            }
            command.push_str(&format!(
                " revoke-device --device-id {}",
                ssh::shell_quote(id)?
            ));
        }
    }
    privilege(user, password, lang, command)
}

pub(crate) fn prepare_renewal_help(
    user: &str,
    password: Option<&str>,
    lang: Lang,
) -> Result<PreparedCommand, ProvisionError> {
    privilege(
        user,
        password,
        lang,
        format!("{SERVER} own-server configure-certificate-renewal --help"),
    )
}

fn privilege(
    user: &str,
    password: Option<&str>,
    lang: Lang,
    command: String,
) -> Result<PreparedCommand, ProvisionError> {
    let mut stdin = Zeroizing::new(Vec::new());
    let command = if user == "root" {
        format!("exec {command}")
    } else if let Some(password) = password {
        if password.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
            return Err(ProvisionError::new(
                ErrorCode::PasswordInvalid,
                "sudo line",
                lang,
            ));
        }
        stdin.extend_from_slice(password.as_bytes());
        stdin.push(b'\n');
        format!("exec sudo -k -S -p '' -- {command}")
    } else {
        format!("exec sudo -n -- {command}")
    };
    Ok(PreparedCommand { command, stdin })
}

fn parse_reply(bytes: &[u8], action: &OwnerAction) -> Result<OwnerReply, ()> {
    if bytes.is_empty() || bytes.len() > 2 * 1024 * 1024 {
        return Err(());
    }
    let reply: OwnerReply = serde_json::from_slice(bytes).map_err(|_| ())?;
    let valid = match (&reply, action) {
        (
            OwnerReply::ConfigureCertificateRenewal {
                schema,
                enabled,
                installed_acceptance,
            },
            OwnerAction::ConfigureCertificateRenewal { .. },
        ) => schema == SCHEMA && *enabled && !*installed_acceptance,
        (
            OwnerReply::RevokeDevice {
                schema,
                device_id,
                revoked,
                registry_generation,
                software_enforcement_bound_ms,
                live_sessions_confirmed,
                installed_acceptance,
            },
            OwnerAction::RevokeDevice(id),
        ) => {
            schema == SCHEMA
                && device_id == id
                && *revoked
                && *registry_generation > 0
                && *software_enforcement_bound_ms == 5000
                && !*live_sessions_confirmed
                && !*installed_acceptance
        }
        (
            OwnerReply::Status {
                certificate_time_policy,
                package_version,
                schema,
                observed_at_unix_secs,
                certificates,
                certificate_action_required,
                installed_acceptance,
            },
            OwnerAction::Status,
        ) => {
            crate::lifecycle_time::policy_matches(schema, certificate_time_policy.as_deref())
                && *observed_at_unix_secs > 0
                && !certificates.is_empty()
                && certificates.len() <= 32
                && !*installed_acceptance
                && package_version.as_ref().is_none_or(|v| v.valid())
                && *certificate_action_required == certificates.iter().any(|c| c.action_required)
                && certificates.iter().all(|c| {
                    crate::lifecycle_time::valid_notice(
                        c,
                        *observed_at_unix_secs,
                        certificate_time_policy.is_some(),
                    )
                })
        }
        _ => crate::lifecycle_devices::reply_matches(&reply, action),
    };
    if !valid {
        return Err(());
    }
    Ok(reply)
}

pub(crate) fn valid_legacy_notice(cert: &CertificateNotice, now: u64) -> bool {
    let remaining = cert.not_after_unix_secs.saturating_sub(now);
    // These thresholds are part of lifecycle.v1, not a TLS authorization rule.
    let state = if now < cert.not_before_unix_secs {
        "not_yet_valid"
    } else if now >= cert.not_after_unix_secs {
        "expired"
    } else if remaining <= 30 * 86400 {
        "critical"
    } else if remaining <= 90 * 86400 {
        "expiring"
    } else {
        "valid"
    };
    ["ca", "relay", "enrollment_outer", "enrollment_inner"].contains(&cert.role.as_str())
        && cert.state == state
        && cert.not_after_unix_secs > cert.not_before_unix_secs
        && cert.seconds_left == cert.not_after_unix_secs.saturating_sub(now)
        && cert.action_required == (cert.state != "valid")
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "lifecycle_time_tests.rs"]
mod time_tests;
