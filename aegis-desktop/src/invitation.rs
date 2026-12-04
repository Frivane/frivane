use crate::Result;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_BYTES: usize = 384 * 1024;
pub const MEMBERS: [&str; 4] = [
    "bundle.json",
    "device-ca.pem",
    "inner-ca.pem",
    "outer-ca.pem",
];

pub struct Invitation {
    pub device_id: String,
    pub members: [Vec<u8>; 4],
}

pub fn device_id_valid(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Same canonical envelope as macOS/Windows. Errors never contain input bytes.
/// Deep trust/profile checks remain in bundle-inspect and redeem.
pub fn parse(raw: &[u8]) -> Result<Invitation> {
    if raw.len() > MAX_BYTES {
        return Err("invite_oversized".into());
    }
    let body = raw.strip_suffix(b"\n").unwrap_or(raw);
    let mut value: Value = serde_json::from_slice(body).map_err(|_| "invite_not_canonical")?;
    let result = admit(&value, body);
    scrub(&mut value);
    result
}

fn admit(value: &Value, body: &[u8]) -> Result<Invitation> {
    let object = value.as_object().ok_or("invite_not_canonical")?;
    if object.keys().map(String::as_str).collect::<Vec<_>>()
        != ["bundle", "device_id", "invitation", "schema"]
        || value["schema"] != "aegis_device_invite_v1"
    {
        return Err("invite_schema_mismatch".into());
    }
    let id = value["device_id"]
        .as_str()
        .filter(|s| device_id_valid(s))
        .ok_or("invite_device_id_invalid")?;
    let token = value["invitation"].as_str().ok_or("invite_token_invalid")?;
    if token.len() != 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invite_token_invalid".into());
    }
    let bundle = value["bundle"].as_object().ok_or("invite_bundle_invalid")?;
    if bundle.keys().map(String::as_str).collect::<Vec<_>>() != MEMBERS {
        return Err("invite_bundle_invalid".into());
    }
    let mut members: [Vec<u8>; 4] = Default::default();
    for (slot, name) in members.iter_mut().zip(MEMBERS) {
        let text = bundle[name].as_str().ok_or("invite_bundle_invalid")?;
        if text.is_empty() || text.len() > 64 * 1024 || text.contains("PRIVATE KEY") {
            return Err("invite_bundle_invalid".into());
        }
        *slot = text.as_bytes().to_vec();
    }
    let encoded = Zeroizing::new(serde_json::to_vec(value)?);
    if encoded.as_slice() != body {
        return Err("invite_not_canonical".into());
    }
    let profile: Value =
        serde_json::from_slice(&members[0]).map_err(|_| "invite_profile_invalid")?;
    if profile["product_mode"] != "full-wide-tun" {
        return Err("invite_full_wide_required".into());
    }
    Ok(Invitation {
        device_id: id.to_owned(),
        members,
    })
}

fn scrub(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(scrub),
        Value::Object(o) => o.values_mut().for_each(scrub),
        _ => (),
    }
}
