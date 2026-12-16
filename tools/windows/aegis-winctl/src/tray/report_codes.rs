//! Only known actions and canonical error codes may leave in diagnostics.
use aegis_provision::ErrorCode;

pub(super) fn action(value: &str) -> &'static str {
    match value {
        "connect" => "connect",
        "disconnect" => "disconnect",
        "join" => "join",
        "enroll" => "enroll",
        "install_service" => "install_service",
        "update" => "update",
        "uninstall" => "uninstall",
        "own_server_install" => "own_server_install",
        "owner_action" => "owner_action",
        _ => "unknown",
    }
}

pub(super) fn result(value: &str) -> String {
    if let Some(code) = ErrorCode::parse(value) {
        return code.as_str().into();
    }
    let fixed = match value {
        "ok"
        | "uac_declined"
        | "timed_out"
        | "winctl_missing"
        | "unknown"
        | "client_missing"
        | "service_already_installed"
        | "invite_extension_required"
        | "invite_unreadable"
        | "invite_oversized"
        | "invite_not_canonical"
        | "invite_schema_mismatch"
        | "invite_device_id_invalid"
        | "invite_bundle_member_invalid"
        | "invite_token_invalid"
        | "invite_stage_failed"
        | "invite_already_staged"
        | "kit_unreadable"
        | "kit_incomplete"
        | "kit_hash_missing"
        | "kit_hash_differs"
        | "kit_changed" => Some(value),
        _ => None,
    };
    if let Some(code) = fixed {
        return code.into();
    }
    // Numeric OS results are re-encoded, never copied from arbitrary text.
    for prefix in ["exit_", "start_failed_"] {
        if let Some(number) = value
            .strip_prefix(prefix)
            .and_then(|n| n.parse::<u32>().ok())
        {
            return format!("{prefix}{number}");
        }
    }
    "unknown".into()
}
