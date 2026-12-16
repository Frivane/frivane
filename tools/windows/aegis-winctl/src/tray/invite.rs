//! «Присоединиться по приглашению…»: the `.aegis-invite` package of the
//! macOS app (`invite_package`, schema `aegis_device_invite_v1`) on Windows.
//!
//! One canonical JSON object holds the device id, the four public bundle
//! files and the single-use token. The admission order and the codes are the
//! macOS ones: size, canonical form, schema, device id
//! (`registry::validate_device_id`), each bundle member (non-empty, at most
//! 64 KiB, UTF-8, no private key), the token (the `protocol::digest` rule).
//! The deep profile and CA checks are `aegis-client device bundle-inspect`,
//! which the enrollment runs before redeeming.
//!
//! The package is staged as an own-server result directory (bundle,
//! `result.json`, `invitation`) so the elevated `aegis-winctl own-server
//! enroll --dir` path, unchanged, enrolls it: there is one enrollment.

use std::path::{Path, PathBuf};

use aegis_core::secure_channel::registry;
use aegis_provision::SecretString;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use super::l10n::tr;
use crate::own_server::store;

pub(crate) const EXTENSION: &str = "aegis-invite";
pub(crate) const SCHEMA: &str = "aegis_device_invite_v1";
pub(crate) const MAX_PACKAGE_BYTES: usize = 384 * 1024;
const MAX_MEMBER_BYTES: usize = 64 * 1024;
/// Bundle members, sorted as the canonical form writes them.
pub(crate) const MEMBERS: [&str; 4] = [
    "bundle.json",
    "device-ca.pem",
    "inner-ca.pem",
    "outer-ca.pem",
];

pub(crate) struct InvitePackage {
    pub(crate) device_id: String,
    /// `MEMBERS` order.
    pub(crate) members: [Vec<u8>; 4],
    token: SecretString,
}

impl std::fmt::Debug for InvitePackage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InvitePackage")
            .field("device_id", &self.device_id)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl InvitePackage {
    #[cfg(test)]
    pub(crate) fn token(&self) -> &SecretString {
        &self.token
    }
}

fn scrub(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(scrub),
        Value::Object(map) => map.values_mut().for_each(scrub),
        _ => {}
    }
}

fn member_ok(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_MEMBER_BYTES
        && std::str::from_utf8(bytes).is_ok()
        && !bytes
            .windows(b"PRIVATE KEY".len())
            .any(|window| window == b"PRIVATE KEY")
}

/// The token rule of `enrollment::protocol::digest` (behind aegis-core's
/// `device-enrollment` feature, which aegis-winctl does not build): exactly
/// 64 lowercase hex digits.
fn token_ok(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The file name ends in `.aegis-invite` (any case).
pub(crate) fn has_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(EXTENSION))
}

/// Admit one package from its bytes. Every refusal is one stable code that
/// names no byte of the file.
pub(crate) fn parse(bytes: &[u8]) -> Result<InvitePackage, &'static str> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err("invite_oversized");
    }
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let mut value: Value = serde_json::from_slice(body).map_err(|_| "invite_not_canonical")?;
    let parsed = admit(&value, body);
    scrub(&mut value);
    parsed
}

fn admit(value: &Value, body: &[u8]) -> Result<InvitePackage, &'static str> {
    let object = value.as_object().ok_or("invite_not_canonical")?;
    let keys: Vec<&str> = object.keys().map(String::as_str).collect();
    if keys != ["bundle", "device_id", "invitation", "schema"] {
        return Err("invite_not_canonical");
    }
    if object.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err("invite_schema_mismatch");
    }
    let device_id = object
        .get("device_id")
        .and_then(Value::as_str)
        .ok_or("invite_device_id_invalid")?;
    registry::validate_device_id(device_id).map_err(|_| "invite_device_id_invalid")?;
    let bundle = object
        .get("bundle")
        .and_then(Value::as_object)
        .ok_or("invite_bundle_member_invalid")?;
    let names: Vec<&str> = bundle.keys().map(String::as_str).collect();
    if names != MEMBERS {
        return Err("invite_not_canonical");
    }
    let mut members: [Vec<u8>; 4] = Default::default();
    for (slot, name) in members.iter_mut().zip(MEMBERS) {
        let text = bundle
            .get(name)
            .and_then(Value::as_str)
            .ok_or("invite_bundle_member_invalid")?;
        if !member_ok(text.as_bytes()) {
            return Err("invite_bundle_member_invalid");
        }
        *slot = text.as_bytes().to_vec();
    }
    let token = object
        .get("invitation")
        .and_then(Value::as_str)
        .ok_or("invite_token_invalid")?;
    if !token_ok(token) {
        return Err("invite_token_invalid");
    }
    // Canonical form: the admitted values re-encode to the very bytes read
    // (keys sorted, no whitespace, serde_json escaping).
    let encoded = Zeroizing::new(serde_json::to_vec(value).map_err(|_| "invite_not_canonical")?);
    if encoded.as_slice() != body {
        return Err("invite_not_canonical");
    }
    Ok(InvitePackage {
        device_id: device_id.to_owned(),
        members,
        token: SecretString::new(token.to_owned()),
    })
}

/// Write the package as an own-server result directory under `base`
/// (`<base>\<device id>`, private): `bundle\` with the four public files,
/// `result.json` and `invitation`. The same file chosen again after a failed
/// join (no network, declined UAC) refreshes that directory; a directory of
/// another device is never touched.
pub(crate) fn stage(
    package: &InvitePackage,
    base: &Path,
    machine: bool,
) -> Result<PathBuf, &'static str> {
    let failed = |_| "invite_stage_failed";
    store::ensure_private_dir(base, machine).map_err(failed)?;
    let dir = base.join(&package.device_id);
    let result = serde_json::json!({
        "device_id": package.device_id,
        "product_mode": "full-wide-tun",
        "source": "invitation",
    });
    let result_bytes = serde_json::to_vec_pretty(&result).map_err(|_| "invite_stage_failed")?;
    if dir.exists() {
        let earlier =
            std::fs::read(dir.join("result.json")).map_err(|_| "invite_already_staged")?;
        if earlier != result_bytes {
            return Err("invite_already_staged");
        }
        store::ensure_private_dir(&dir, machine).map_err(failed)?;
        store::shred(&dir.join("invitation"));
    } else {
        store::ensure_private_dir(&dir, machine).map_err(failed)?;
        store::write_new(&dir.join("result.json"), &result_bytes, machine).map_err(failed)?;
    }
    let bundle = dir.join("bundle");
    store::ensure_private_dir(&bundle, machine).map_err(failed)?;
    for (name, bytes) in MEMBERS.iter().zip(&package.members) {
        let path = bundle.join(name);
        if path.exists() {
            std::fs::remove_file(&path).map_err(failed)?;
        }
        store::write_new(&path, bytes, machine).map_err(failed)?;
    }
    store::write_new(
        &dir.join("invitation"),
        package.token.expose().as_bytes(),
        machine,
    )
    .map_err(failed)?;
    Ok(dir)
}

/// Remove a staged invitation (overwrite, flush, delete), after the
/// enrollment spent it or failed.
pub(crate) fn shred_staged(dir: &Path) {
    store::shred(&dir.join("invitation"));
}

/// One sentence per code, for the message box.
/// What a failed `own-server enroll` tells the user, for both ways in
/// (the join menu and the own-server window): a refused invitation in plain
/// words, any other failure with its exit code.
pub(crate) fn enroll_failure(outcome: &super::command::Outcome) -> String {
    match outcome {
        super::command::Outcome::Failed(code)
            if i64::from(*code) == i64::from(crate::own_server::EXIT_INVITATION_REFUSED) =>
        {
            text("invitation_refused").to_owned()
        }
        _ => outcome.text("own-server enroll"),
    }
}

pub(crate) fn text(code: &str) -> &'static str {
    match code {
        "client_missing" => tr(
            "aegis-client.exe is not next to Frivane, so this PC cannot join. Open Frivane from its complete kit and choose the same file again.",
            "Рядом с Frivane нет aegis-client.exe, поэтому этот ПК не может присоединиться. Откройте Frivane из полного комплекта и выберите тот же файл снова.",
        ),
        "service_already_installed" => tr(
            "Frivane is already installed on this PC and keeps its profile. To use another invitation, choose Change Profile in the menu. The invitation was not used.",
            "Frivane уже установлен на этом ПК и держит свой профиль. Чтобы взять другое приглашение, выберите в меню «Сменить профиль…». Приглашение не использовано.",
        ),
        "invite_extension_required" => tr(
            "Choose a file whose name ends in .aegis-invite.",
            "Выберите файл с расширением .aegis-invite.",
        ),
        "invite_unreadable" => tr("The file cannot be read.", "Файл не читается."),
        "invite_oversized" | "invite_not_canonical" | "invite_schema_mismatch" => tr(
            "This is not a Frivane invitation, or it was changed. Ask for a new one.",
            "Это не приглашение Frivane, или его изменили. Попросите новое.",
        ),
        "invite_device_id_invalid" | "invite_bundle_member_invalid" | "invite_token_invalid" => tr(
            "The invitation is damaged. Ask for a new one.",
            "Приглашение повреждено. Попросите новое.",
        ),
        "invitation_refused" => tr(
            "The server did not accept this invitation: it has expired or was already used. Ask for a new invitation and choose its file.",
            "Сервер не принял приглашение: срок его действия истёк или оно уже использовано. Попросите новое приглашение и выберите его файл.",
        ),
        "invite_already_staged" => tr(
            "This invitation was already opened on this PC. If joining failed, ask for a new invitation.",
            "Это приглашение уже открывали на этом ПК. Если присоединиться не удалось, попросите новое.",
        ),
        _ => tr(
            "The invitation could not be prepared.",
            "Приглашение не удалось подготовить.",
        ),
    }
}
