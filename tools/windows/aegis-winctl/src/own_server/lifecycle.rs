//! Windows CLI and tray share the Rust pinned owner control plane.
use super::*;
use aegis_provision::{owner_lifecycle, owner_reply_text, OwnerAction, OwnerRequest};

#[derive(Args)]
pub(super) struct ManageArgs {
    #[command(flatten)]
    access: InstallArgs,
    #[arg(long, default_value = "devices")]
    action: String,
    #[arg(long, default_value = "")]
    device_id: String,
    #[arg(long, default_value = "")]
    name: String,
    #[arg(long)]
    confirm_revoke: bool,
}

impl ManageArgs {
    pub(super) fn lang(&self) -> &str {
        &self.access.lang
    }
}

pub(super) fn execute(args: ManageArgs, env: &mut Env) -> Result<Value, ProvisionError> {
    let lang = parse_lang(&args.access.lang)?;
    let action = action(&args, lang)?;
    let (host, port, user) = form_fields(&args.access, lang)?;
    let state = state_dir(args.access.state_dir.as_deref(), env.elevated, lang)?;
    let saved = load_pin(&state, &host, port, lang)?;
    let fingerprint = choose_pin(args.access.fingerprint.as_deref(), saved.as_deref(), lang)?
        .ok_or_else(|| {
            failed(
                ErrorCode::HostKeyUnconfirmed,
                "saved host key required",
                lang,
            )
        })?;
    let mut credentials = read_credentials(&args.access, &host, &user, env, lang)?;
    let mut parsed = parse_form(&args.access, &mut credentials, &env.console, lang)?;
    let mut request = OwnerRequest {
        host,
        port,
        user,
        fingerprint,
        lang,
        password: parsed.password.take(),
        identity_pem: parsed.key_pem.take(),
        passphrase: parsed.passphrase.take(),
    };
    let runtime =
        tokio::runtime::Runtime::new().map_err(|_| failed(ErrorCode::Internal, "runtime", lang))?;
    let reply = runtime.block_on(owner_lifecycle(&mut request, action))?;
    let paths: Vec<PathBuf> = if args.access.packages.is_empty() {
        env.exe_dir
            .as_ref()
            .map(|dir| PACKAGE_NAMES.iter().map(|name| dir.join(name)).collect())
            .unwrap_or_default()
    } else {
        args.access.packages
    };
    let text = format!(
        "{}{}",
        aegis_provision::owner_update_text(&reply, &paths),
        owner_reply_text(&reply)
    );
    Ok(json!({"owner_action":true,"text":text,"reply":reply}))
}

fn action(args: &ManageArgs, lang: Lang) -> Result<OwnerAction, ProvisionError> {
    match args.action.as_str() {
        "devices" => Ok(OwnerAction::Devices),
        "status" => Ok(OwnerAction::Status),
        "revoke-device" if args.confirm_revoke && device_id_ok(&args.device_id) => {
            Ok(OwnerAction::RevokeDevice(args.device_id.clone()))
        }
        "name-device" if device_id_ok(&args.device_id) => Ok(OwnerAction::NameDevice {
            device_id: args.device_id.clone(),
            name: args.name.clone(),
        }),
        _ => Err(failed(
            ErrorCode::ConfirmationRequired,
            "owner action",
            lang,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownserver_os06_windows_manage_requires_confirmed_exact_id() {
        use clap::Parser;
        #[derive(Parser)]
        struct Test {
            #[command(flatten)]
            args: ManageArgs,
        }
        let mut parsed = Test::try_parse_from([
            "fixture",
            "--host",
            "fixture",
            "--user",
            "root",
            "--action",
            "revoke-device",
            "--device-id",
            "phone",
        ])
        .unwrap();
        assert!(action(&parsed.args, Lang::En).is_err());
        parsed.args.confirm_revoke = true;
        assert!(
            matches!(action(&parsed.args, Lang::En), Ok(OwnerAction::RevokeDevice(id)) if id == "phone")
        );
    }
}
