//! Pinned owner actions for native applications. No package or remote scripts.
use super::*;
use crate::{owner_lifecycle, owner_reply_text, owner_update_text, OwnerAction, OwnerRequest};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    offered_packages: Vec<std::path::PathBuf>,
    host: String,
    port: u16,
    user: String,
    fingerprint: String,
    action: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    confirm_revoke: bool,
    #[serde(default = "default_lang")]
    lang: String,
}

fn action(request: &Request) -> Result<OwnerAction, ProvisionError> {
    match request.action.as_str() {
        "devices" => Ok(OwnerAction::Devices),
        "status" => Ok(OwnerAction::Status),
        "name-device" => Ok(OwnerAction::NameDevice {
            device_id: request.device_id.clone(),
            name: request.name.clone(),
        }),
        "revoke-device" if request.confirm_revoke => {
            Ok(OwnerAction::RevokeDevice(request.device_id.clone()))
        }
        _ => Err(ProvisionError::new(
            ErrorCode::ConfirmationRequired,
            "owner action",
            Lang::En,
        )),
    }
}

/// Return public `reply` JSON and native-display `text`. Free via string_free.
/// No TOFU callback: the application must supply its saved SSH fingerprint.
///
/// # Safety
/// Inputs are null or NUL-terminated; outputs are null or writable pointers.
/// Do not call from a thread already running a Tokio runtime.
#[no_mangle]
pub unsafe extern "C" fn aegis_provision_owner_action(
    request_json: *const c_char,
    password: *const c_char,
    identity_pem: *const c_char,
    passphrase: *const c_char,
    out_result: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if !out_result.is_null() {
        unsafe { *out_result = ptr::null_mut() };
    }
    if !out_error.is_null() {
        unsafe { *out_error = ptr::null_mut() };
    }
    let result = std::panic::catch_unwind(|| {
        let text = c_text(request_json)?.unwrap_or_default();
        let parsed: Request = serde_json::from_str(&text)
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "owner request", Lang::En))?;
        let action = action(&parsed)?;
        let mut request = OwnerRequest {
            host: parsed.host,
            port: parsed.port,
            user: parsed.user,
            fingerprint: parsed.fingerprint,
            lang: Lang::parse(&parsed.lang).unwrap_or(Lang::En),
            password: optional_secret(password)?,
            identity_pem: optional_secret(identity_pem)?,
            passphrase: optional_secret(passphrase)?,
        };
        let runtime = tokio::runtime::Runtime::new()
            .map_err(|_| ProvisionError::new(ErrorCode::Internal, "runtime", request.lang))?;
        let reply = runtime.block_on(owner_lifecycle(&mut request, action))?;
        let text = format!(
            "{}{}",
            owner_update_text(&reply, &parsed.offered_packages),
            owner_reply_text(&reply)
        );
        Ok::<_, ProvisionError>(serde_json::json!({"text":text,"reply":reply}).to_string())
    });
    match result {
        Ok(Ok(value)) => {
            write_out(out_result, &value);
            0
        }
        _ => {
            // No panic payload or peer-controlled text crosses the native boundary.
            let error = ProvisionError::new(
                ErrorCode::RemoteFailed,
                "owner action failed; verify saved SSH pin and package version",
                Lang::En,
            );
            write_out(out_error, &error_json(&error));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownserver_os06_native_revoke_requires_explicit_confirmation() {
        let mut request: Request = serde_json::from_value(serde_json::json!({"host":"fixture",
            "port":22,"user":"root","fingerprint":"fixture","action":"revoke-device","device_id":"phone"})).unwrap();
        assert!(action(&request).is_err());
        request.confirm_revoke = true;
        assert!(matches!(action(&request), Ok(OwnerAction::RevokeDevice(id)) if id == "phone"));
    }
}
