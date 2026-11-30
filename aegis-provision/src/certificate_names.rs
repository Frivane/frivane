//! Bind a fresh profile to its installed certificate, or retain exact old bytes.
//! The authenticated SSH materials response carries public names, never a key.
use base64::Engine;
use serde_json::Value;

use crate::error::{ErrorCode, ProvisionError};
use crate::text::Lang;

// Share the std-only admission owner without pulling the core crypto/runtime
// dependency graph into the provisioning FFI crate.
#[path = "../../aegis-core/src/wire_route.rs"]
mod wire_route;
use wire_route::valid as valid_path;
#[path = "same_tuple.rs"]
mod same_tuple;

fn invalid(lang: Lang) -> ProvisionError {
    ProvisionError::new(
        ErrorCode::RemoteFailed,
        "certificate-profile-identity",
        lang,
    )
}

fn profile_names(value: &Value, lang: Lang) -> Result<[String; 3], ProvisionError> {
    let fields = [
        &value["outer_server_name"],
        &value["inner_server_name"],
        &value["enrollment"]["inner_server_name"],
    ];
    let mut names = [String::new(), String::new(), String::new()];
    for (slot, field) in names.iter_mut().zip(fields) {
        *slot = field
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 253)
            .ok_or_else(|| invalid(lang))?
            .to_owned();
    }
    Ok(names)
}

fn apply_names(value: &mut Value, names: &[String; 3], lang: Lang) -> Result<(), ProvisionError> {
    value["outer_server_name"] = names[0].clone().into();
    value["inner_server_name"] = names[1].clone().into();
    value["enrollment"]["outer_server_name"] = names[0].clone().into();
    value["enrollment"]["inner_server_name"] = names[2].clone().into();
    for endpoint in value["relay_endpoints"]
        .as_array_mut()
        .ok_or_else(|| invalid(lang))?
    {
        endpoint["server_name"] = names[0].clone().into();
    }
    Ok(())
}

fn fresh_path(materials: &Value, lang: Lang) -> Result<String, ProvisionError> {
    let encoded = materials["wire_b64"]
        .as_str()
        .filter(|s| s.len() <= 2048)
        .ok_or_else(|| invalid(lang))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| invalid(lang))?;
    let wire: Value = serde_json::from_slice(&bytes).map_err(|_| invalid(lang))?;
    if wire["version"].as_u64() != Some(1) {
        return Err(invalid(lang));
    }
    wire["secure_grpc_path"]
        .as_str()
        .filter(|p| valid_path(p))
        .map(str::to_owned)
        .ok_or_else(|| invalid(lang))
}

pub(crate) fn bind_profile(
    proposed: Vec<u8>,
    materials: &Value,
    decision: &str,
    lang: Lang,
) -> Result<Vec<u8>, ProvisionError> {
    let mut value: Value = serde_json::from_slice(&proposed).map_err(|_| invalid(lang))?;
    if decision == "update" {
        let encoded = materials["profile_b64"]
            .as_str()
            .filter(|s| s.len() <= 90_000)
            .ok_or_else(|| invalid(lang))?;
        let old = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| invalid(lang))?;
        if old.len() > 65_536 {
            return Err(invalid(lang));
        }
        let installed: Value = serde_json::from_slice(&old).map_err(|_| invalid(lang))?;
        apply_names(&mut value, &profile_names(&installed, lang)?, lang)?;
        if let Some(path) = installed.get("secure_grpc_path") {
            if !path.as_str().is_some_and(valid_path) {
                return Err(invalid(lang));
            }
            value["secure_grpc_path"] = path.clone();
        }
        // No surprise port/mode/carrier change or silently re-pinned digest.
        same_tuple::preserve(&mut value, &installed, lang)?;
        if value != installed {
            return Err(invalid(lang));
        }
        return Ok(old);
    }
    if decision != "install" {
        return Err(invalid(lang));
    }
    let source = materials["server_names"]
        .as_array()
        .filter(|names| names.len() == 3)
        .ok_or_else(|| invalid(lang))?;
    let mut names = [String::new(), String::new(), String::new()];
    for (index, slot) in names.iter_mut().enumerate() {
        let name = source[index].as_str().ok_or_else(|| invalid(lang))?;
        let ip = name
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| invalid(lang))?;
        let relay = value["relay_server"]
            .as_str()
            .ok_or_else(|| invalid(lang))?
            .parse::<std::net::SocketAddrV4>()
            .map_err(|_| invalid(lang))?;
        if ip != *relay.ip() || ip.is_unspecified() || ip.is_multicast() {
            return Err(invalid(lang));
        }
        *slot = name.to_owned();
    }
    if names[0] != names[1] || names[0] != names[2] {
        return Err(invalid(lang));
    }
    apply_names(&mut value, &names, lang)?;
    value["secure_grpc_path"] = fresh_path(materials, lang)?.into();
    same_tuple::bind(&mut value, &materials["wire_b64"], lang)?;
    serde_json::to_vec(&value).map_err(|_| invalid(lang))
}

#[cfg(test)]
#[path = "certificate_names_tests.rs"]
mod tests;
