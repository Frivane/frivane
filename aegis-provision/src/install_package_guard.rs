//! Run the signed package guard before installation and after commit.
use super::*;
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "install_owner_update_tests.rs"]
mod owner_update_tests;

pub(super) struct PreservedProfile {
    pub profile: Vec<u8>,
    pub ca: Vec<u8>,
}

fn preserved(
    reply: &serde_json::Value,
    lang: Lang,
) -> Result<Option<PreservedProfile>, ProvisionError> {
    let value = &reply["owner_update"];
    if value.is_null() {
        return Ok(None);
    }
    let refused = || {
        ProvisionError::new(
            ErrorCode::PackageSignature,
            "owner P0 receipt invalid; no profile migration performed",
            lang,
        )
    };
    let profile =
        hex::decode(value["profile_hex"].as_str().ok_or_else(refused)?).map_err(|_| refused())?;
    let ca = hex::decode(value["ca_hex"].as_str().ok_or_else(refused)?).map_err(|_| refused())?;
    if profile.len() > 65536
        || ca.len() > 65536
        || ca.is_empty()
        || value["profile_sha256"].as_str() != Some(profile::profile_digest(&profile, &ca).as_str())
    {
        return Err(refused());
    }
    Ok(Some(PreservedProfile { profile, ca }))
}

pub(super) fn require_preserving_offer(
    request: &InstallRequest,
    facts: &Facts,
    plan: Plan,
) -> Result<(), ProvisionError> {
    match (plan, request.carriers, &facts.existing) {
        (Plan::Update, Some(wanted), Some(ExistingKind::Own { quic, .. }))
            if (wanted == Carriers::Quic) != *quic =>
        {
            Err(ProvisionError::new(
                ErrorCode::ExistingChoiceRequired,
                "ordinary update preserves P0 carriers; explicit owner migration required",
                request.lang,
            ))
        }
        _ => Ok(()),
    }
}

pub(super) async fn prepare(
    session: &mut Session,
    mode: SudoMode,
    package: &Package,
    binary: &str,
    secrets: &Secrets,
    request: &InstallRequest,
    advertise: &str,
) -> Result<Option<PreservedProfile>, ProvisionError> {
    package::release::require_install_identity(package)?;
    session.upload(binary, "0700", &package.server).await?;
    let stamp = serde_json::to_vec(&package.stamp)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "package stamp", request.lang))?;
    session
        .upload(&format!("{binary}.manifest"), "0600", &stamp)
        .await?;
    let command = prepare_command(binary, &package.manifest.server_sha256, request, advertise)?;
    let reply = execute(
        session,
        mode,
        &command,
        package,
        secrets,
        false,
        request.lang,
    )
    .await?;
    preserved(&reply, request.lang)
}

pub(super) async fn commit(
    session: &mut Session,
    mode: SudoMode,
    package: &Package,
    binary: &str,
    secrets: &Secrets,
    lang: Lang,
) -> Result<(), ProvisionError> {
    let stamp = ssh::shell_quote(&format!("{binary}.manifest"))?;
    let command = format!(
        "/opt/aegis-own/bin/aegis-server own-server package-commit --manifest-file {stamp}"
    );
    execute(session, mode, &command, package, secrets, true, lang).await.map(|_|())
        .map_err(|_| ProvisionError::new(ErrorCode::CommitApplied,
            "server committed; package floor finalization unconfirmed; retry exact signed package", lang))
}

pub(super) fn prepare_command(
    binary: &str,
    expected: &str,
    request: &InstallRequest,
    advertise: &str,
) -> Result<String, ProvisionError> {
    let stamp = format!("{binary}.manifest");
    let relay = request.relay_port.to_string();
    let enroll = request.enroll_port.to_string();
    let mut args = vec!["own-server", "package-prepare", "--manifest-file", &stamp];
    if request.adopt_legacy_package_state {
        args.push("--adopt-legacy");
    }
    args.extend([
        "--preserve-advertise",
        advertise,
        "--preserve-relay-port",
        &relay,
        "--preserve-enroll-port",
        &enroll,
        "--preserve-product-mode",
        request.product_mode.as_str(),
    ]);
    crate::verified_server::command(binary, expected, &args)
}

/// The sudo prefix of one signed-binary command and the stdin it reads.
pub(super) fn privilege(
    mode: SudoMode,
    secrets: &Secrets,
    lang: Lang,
) -> Result<(&'static str, Zeroizing<Vec<u8>>), ProvisionError> {
    let mut input = Zeroizing::new(Vec::new());
    let prefix = match mode {
        SudoMode::Root => "exec",
        SudoMode::Passwordless => "exec sudo -n --",
        SudoMode::NeedsPassword => {
            let password = secrets
                .password
                .as_ref()
                .ok_or_else(|| ProvisionError::new(ErrorCode::SudoPasswordRequired, "", lang))?;
            if password
                .expose()
                .chars()
                .any(|c| matches!(c, '\n' | '\r' | '\0'))
            {
                return Err(ProvisionError::new(
                    ErrorCode::PasswordInvalid,
                    "sudo line",
                    lang,
                ));
            }
            input.extend_from_slice(password.expose().as_bytes());
            input.push(b'\n');
            "exec sudo -k -S -p '' --"
        }
        SudoMode::No => return Err(ProvisionError::new(ErrorCode::SudoRequired, "", lang)),
    };
    Ok((prefix, input))
}

async fn execute(
    session: &mut Session,
    mode: SudoMode,
    invocation: &str,
    package: &Package,
    secrets: &Secrets,
    committed: bool,
    lang: Lang,
) -> Result<serde_json::Value, ProvisionError> {
    let (prefix, input) = privilege(mode, secrets, lang)?;
    let command = format!("{prefix} {invocation}");
    let output = session
        .exec(&command, &input, Duration::from_secs(45))
        .await?;
    if !committed {
        crate::verified_server::check(&output, lang)?;
    }
    let refused = || {
        ProvisionError::new(ErrorCode::PackageSignature,
        "package/owner update refused; existing state is not migrated. Inspect own-server owner-update-status; retry exact package or explicit recovery, never reset the floor", lang)
    };
    if output.status != 0 || output.stdout.len() > 384 * 1024 {
        return Err(refused());
    }
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|_| refused())?;
    if reply["schema"] != "aegis.own-server.package-guard.v1"
        || reply["committed"] != committed
        || reply["build_number"].as_u64() != package.manifest.build_number
        || reply["manifest_sha256"].as_str()
            != Some(
                package
                    .stamp
                    .manifest_sha256()
                    .map_err(|_| refused())?
                    .as_str(),
            )
    {
        return Err(refused());
    }
    Ok(reply)
}
