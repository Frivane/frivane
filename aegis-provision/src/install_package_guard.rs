//! Run only the package's verified signed Rust binary; no new interpreter step.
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
    let mut command = command(
        binary,
        &format!("{binary}.manifest"),
        false,
        request.adopt_legacy_package_state,
    )?;
    command.push_str(&format!(" --preserve-advertise {} --preserve-relay-port {} --preserve-enroll-port {} --preserve-product-mode {}",
        ssh::shell_quote(advertise)?,request.relay_port,request.enroll_port,ssh::shell_quote(request.product_mode.as_str())?));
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
    let command = command(
        "/opt/aegis-own/bin/aegis-server",
        &format!("{binary}.manifest"),
        true,
        false,
    )?;
    execute(session, mode, &command, package, secrets, true, lang).await.map(|_|())
        .map_err(|_| ProvisionError::new(ErrorCode::CommitApplied,
            "server committed; package floor finalization unconfirmed; retry exact signed package", lang))
}

fn command(binary: &str, stamp: &str, commit: bool, adopt: bool) -> Result<String, ProvisionError> {
    let binary = ssh::shell_quote(binary)?;
    let stamp = ssh::shell_quote(stamp)?;
    let verb = if commit {
        "package-commit"
    } else {
        "package-prepare"
    };
    let adopt = if adopt && !commit {
        " --adopt-legacy"
    } else {
        ""
    };
    Ok(format!(
        "{binary} own-server {verb} --manifest-file {stamp}{adopt}"
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownserver_os09_remote_guard_uses_signed_rust_binary_without_interpreter() {
        let value = command("/fixture/server", "/fixture/stamp", false, false).unwrap();
        assert!(value.starts_with("'/fixture/server' own-server "));
        assert!(value.contains("package-prepare --manifest-file '/fixture/stamp'"));
        assert!(
            !value.contains("python")
                && !value.contains("/bin/sh")
                && !value.contains("--adopt-legacy")
        );
        assert!(command("/fixture/server", "/fixture/stamp", false, true)
            .unwrap()
            .contains("--adopt-legacy"));
    }
}
