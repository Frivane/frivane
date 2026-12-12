//! Explicit owner-delivered installation, list update and armored recovery.
//! No clipboard, network or filesystem polling occurs in the provider.
use super::{
    record::refused,
    store::{other_identity, Store},
};
use aegis_client::own_fleet::{Binding, State};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{io, path::Path};

pub const MAX_REQUEST: usize = 192 * 1024;

fn digest(state: &State) -> io::Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(state).map_err(|_| refused())?)
    ))
}

fn exact(value: &Value, fields: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
    })
}

pub(crate) fn decode(bytes: &[u8]) -> io::Result<Value> {
    if bytes.len() > MAX_REQUEST {
        return Err(refused());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| refused())?;
    if !exact(&value, &["operation", "binding", "document"])
        || serde_json::to_vec(&value).map_err(|_| refused())? != bytes
        || !matches!(
            value["operation"].as_str(),
            Some("install" | "update" | "envelope")
        )
        || !value["document"].is_string()
    {
        return Err(refused());
    }
    if (value["operation"] == "install") == value["binding"].is_null() {
        return Err(refused());
    }
    Ok(value)
}

pub fn request(operation: &str, binding: Option<Binding>, document: &[u8]) -> io::Result<Vec<u8>> {
    let document = std::str::from_utf8(document).map_err(|_| refused())?;
    let bytes = serde_json::to_vec(
        &json!({"operation": operation, "binding": binding, "document": document}),
    )
    .map_err(|_| refused())?;
    decode(&bytes)?;
    Ok(bytes)
}

fn candidate(store: &Store, request: &Value, now: u64) -> io::Result<State> {
    let document = request["document"].as_str().ok_or_else(refused)?.as_bytes();
    if request["operation"] == "install" {
        let binding: Binding =
            serde_json::from_value(request["binding"].clone()).map_err(|_| refused())?;
        let previous = store.read()?;
        let state = State::install(binding, document, now).map_err(|_| refused())?;
        if let Some(previous) = previous {
            // Only a list of another identity gives way to a first
            // installation, and never to an older list of the same owner.
            let same_owner = previous.binding.fleet_id == state.binding.fleet_id
                && previous.binding.signing_key == state.binding.signing_key;
            if !other_identity(&previous, &state.binding.profile_sha256)
                || same_owner && state.checkpoint.revision < previous.checkpoint.revision
            {
                return Err(refused());
            }
        }
        return Ok(state);
    }
    let mut state = store.read()?.ok_or_else(refused)?;
    if request["operation"] == "envelope" {
        state
            .import_envelope(document, now)
            .map_err(|_| refused())?;
    } else {
        state.update(document, now).map_err(|_| refused())?;
    }
    Ok(state)
}

pub(crate) fn provider(bytes: &[u8]) -> Result<Value, &'static str> {
    let request = decode(bytes).map_err(|_| "fleet_request_refused")?;
    let exclusive = crate::identity_import::PROVIDER_TREE_GATE.exclusive()?;
    if !crate::provider_xpc::fleet_update_idle() || crate::leak_guard::LEAK_GUARD.guarding_now() {
        return Err("session_live");
    }
    let mut inputs = crate::app_group::CapturedAppGroupInputs::capture_fleet_update(&exclusive)
        .map_err(|_| "fleet_identity_refused")?;
    let public = inputs
        .captured_public_payload()
        .map_err(|_| "fleet_identity_refused")?;
    let profile = inputs
        .captured_public_profile_digest()
        .map_err(|_| "fleet_identity_refused")?;
    let ca =
        aegis_client::own_fleet::ca_digest(&public[3]).map_err(|_| "fleet_identity_refused")?;
    drop(inputs);
    let (container, uid) =
        crate::app_group::signed_provider_container().map_err(|_| "fleet_container_refused")?;
    let now =
        aegis_core::secure_channel::registry::unix_now().map_err(|_| "fleet_clock_refused")?;
    accept(&container, uid, &request, &public, (&profile, &ca), now)
}

/// The provider's decision and publication in `container`. `identity` is the
/// held bundle digest and device CA digest.
pub(super) fn accept(
    container: &Path,
    uid: u32,
    request: &Value,
    public: &[Vec<u8>; 4],
    identity: (&str, &str),
    now: u64,
) -> Result<Value, &'static str> {
    let store = Store::open(container, uid, true)
        .map_err(|_| "fleet_store_refused")?
        .ok_or("fleet_store_refused")?;
    let state = candidate(&store, request, now).map_err(|_| "fleet_document_refused")?;
    if (
        state.binding.profile_sha256.as_str(),
        state.binding.device_ca_sha256.as_str(),
    ) != identity
    {
        return Err("fleet_binding_refused");
    }
    // Admit the whole generation against retained roots/template before publication.
    super::provider::validate(&state, public, now).map_err(|_| "fleet_template_refused")?;
    store
        .without_other_identity(&state.binding.profile_sha256)
        .and_then(|store| store.commit(&state))
        .map_err(|_| "fleet_commit_refused")?;
    Ok(
        json!({"revision": state.checkpoint.revision, "accepted_at": now, "preferred": state.preferred, "sha256": digest(&state).map_err(|_| "fleet_commit_refused")?}),
    )
}

pub(crate) fn report(value: Value) -> Option<Value> {
    if !exact(&value, &["revision", "accepted_at", "preferred", "sha256"])
        || value["revision"].as_u64()? == 0
        || value["accepted_at"].as_u64()? == 0
    {
        return None;
    }
    let hash = value["sha256"].as_str()?;
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !(value["preferred"].is_null()
            || value["preferred"]
                .as_str()
                .is_some_and(|id| id.len() <= 128 && !id.chars().any(char::is_control)))
    {
        return None;
    }
    Some(value)
}

/// The host keeps its own private copy only after exact provider readback.
/// If publication fails, the provider has committed: report an unsynchronized
/// host copy and let the owner retry the same signed document.
pub fn host(
    bytes: &[u8],
    send: impl FnOnce(&[u8]) -> Result<Value, &'static str>,
) -> Result<(), &'static str> {
    let request = decode(bytes).map_err(|_| "fleet_request_refused")?;
    let (container, uid) =
        crate::app_group::signed_host_container().map_err(|_| "fleet_container_refused")?;
    host_in(&container, uid, bytes, &request, send)
}

pub(super) fn host_in(
    container: &Path,
    uid: u32,
    bytes: &[u8],
    request: &Value,
    send: impl FnOnce(&[u8]) -> Result<Value, &'static str>,
) -> Result<(), &'static str> {
    let store = Store::open(container, uid, true)
        .map_err(|_| "fleet_store_refused")?
        .ok_or("fleet_store_refused")?;
    let reply = report(send(bytes)?).ok_or("fleet_reply_refused")?;
    let now = reply["accepted_at"].as_u64().ok_or("fleet_reply_refused")?;
    let mut state = candidate(&store, request, now).map_err(|_| "fleet_host_sync_refused")?;
    state.preferred = reply["preferred"].as_str().map(str::to_owned);
    if state.checkpoint.revision != reply["revision"].as_u64().ok_or("fleet_reply_refused")?
        || digest(&state).map_err(|_| "fleet_host_sync_refused")? != reply["sha256"]
    {
        return Err("fleet_host_sync_refused");
    }
    store
        .without_other_identity(&state.binding.profile_sha256)
        .and_then(|store| store.commit(&state))
        .map_err(|_| "fleet_host_sync_refused")
}

/// A selected file may contain a canonical request, an owner handoff with
/// binding + manifest, a signed list, or an armored recovery envelope.
pub fn file_request(document: &[u8], envelope: bool) -> io::Result<Vec<u8>> {
    if decode(document).is_ok() {
        return Ok(document.to_vec());
    }
    if let Ok(value) = serde_json::from_slice::<Value>(document) {
        if exact(&value, &["binding", "manifest"]) {
            let binding =
                serde_json::from_value(value["binding"].clone()).map_err(|_| refused())?;
            let document = &value["manifest"];
            let bytes = match document["manifest"]["schema"].as_str() {
                Some(aegis_core::own_fleet::SCHEMA) => serde_json::to_vec(
                    &serde_json::from_value::<aegis_core::own_fleet::SignedManifest>(
                        document.clone(),
                    )
                    .map_err(|_| refused())?,
                ),
                Some(aegis_core::own_fleet::SCHEMA_V2) => serde_json::to_vec(
                    &serde_json::from_value::<aegis_core::own_fleet::SignedManifestV2>(
                        document.clone(),
                    )
                    .map_err(|_| refused())?,
                ),
                _ => return Err(refused()),
            }
            .map_err(|_| refused())?;
            return request("install", Some(binding), &bytes);
        }
    }
    request(if envelope { "envelope" } else { "update" }, None, document)
}

/// Canonical bounded request validation for the host file picker.
pub fn decode_request(bytes: &[u8]) -> io::Result<()> {
    decode(bytes).map(|_| ())
}

/// A new private request file in the signed containing app's own App Group.
/// The menu deletes this exact file after its bounded child finishes.
pub fn stage(bytes: &[u8]) -> io::Result<std::path::PathBuf> {
    decode(bytes)?;
    let (container, uid) = crate::app_group::signed_host_container()?;
    let held = crate::app_group::HeldContainer::open(&container, uid)?;
    let mut nonce = [0u8; 16];
    // SAFETY: owned output buffer, size matches.
    unsafe { libc::arc4random_buf(nonce.as_mut_ptr().cast(), nonce.len()) };
    let name = format!("fleet-request-{:032x}.json", u128::from_ne_bytes(nonce));
    super::record::publish(held.file(), &name, uid, bytes, false)?;
    held.revalidate_identity()?;
    Ok(container.join(name))
}

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod tests;
