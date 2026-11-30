//! Only fresh material opts into same-tuple enrollment; updates keep old bytes.
use crate::{
    error::{ErrorCode, ProvisionError},
    text::Lang,
};
use base64::Engine;
use serde_json::Value;

fn invalid(lang: Lang) -> ProvisionError {
    ProvisionError::new(
        ErrorCode::RemoteFailed,
        "same-tuple enrollment profile rejected",
        lang,
    )
}

pub(super) fn bind(
    profile: &mut Value,
    wire_b64: &Value,
    lang: Lang,
) -> Result<(), ProvisionError> {
    let encoded = wire_b64
        .as_str()
        .filter(|s| s.len() <= 2048)
        .ok_or_else(|| invalid(lang))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| invalid(lang))?;
    let wire: Value = serde_json::from_slice(&bytes).map_err(|_| invalid(lang))?;
    let path = wire["enrollment_grpc_path"]
        .as_str()
        .filter(|p| super::wire_route::valid(p))
        .ok_or_else(|| invalid(lang))?;
    if Some(path) == profile["secure_grpc_path"].as_str() {
        return Err(invalid(lang));
    }
    profile["enrollment"]["grpc_path"] = path.into();
    profile["enrollment"]["authority_server"] = profile["relay_server"].clone();
    Ok(())
}

pub(super) fn preserve(
    profile: &mut Value,
    installed: &Value,
    lang: Lang,
) -> Result<(), ProvisionError> {
    if let Some(path) = installed["enrollment"].get("grpc_path") {
        let path = path
            .as_str()
            .filter(|p| super::wire_route::valid(p))
            .ok_or_else(|| invalid(lang))?;
        profile["enrollment"]["grpc_path"] = path.into();
        profile["enrollment"]["authority_server"] = profile["relay_server"].clone();
    }
    Ok(())
}
