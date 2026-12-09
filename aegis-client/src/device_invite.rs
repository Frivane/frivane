//! The `.aegis-invite` package (`aegis_device_invite_v1`).
//!
//! Canonical JSON, the four public bundle files, a device id, and one
//! 64-character invitation token. A new own-server install is
//! `aegis_device_bundle_v4`. An invitation issued earlier as v3 still parses.
//! Socks-only parses as a profile and is not a tunnel this phone opens. The
//! token is zeroized when the package is dropped. This module does not read
//! the filesystem; the caller decides where the admitted bytes are stored.

use aegis_client::{device_bundle_profile, public_profile_file};
use aegis_core::{
    secure_channel::{enrollment, enrollment::protocol, registry},
    wide_product::WideProductMode,
};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

pub const SCHEMA: &str = "aegis_device_invite_v1";
pub const MAX_PACKAGE_BYTES: usize = 384 * 1024;

const MEMBERS: [&str; 4] = public_profile_file::MEMBERS;

pub struct InvitePackage {
    device_id: String,
    public: [Vec<u8>; 4],
    token: Zeroizing<String>,
}

impl std::fmt::Debug for InvitePackage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InvitePackage")
            .field("device_id", &self.device_id)
            .field("invitation", &"<redacted>")
            .finish()
    }
}

impl InvitePackage {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_PACKAGE_BYTES {
            return Err("invite_oversized");
        }
        let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        let mut value: Value = serde_json::from_slice(body).map_err(|_| "invite_not_canonical")?;
        let parsed = (|| {
            let object = value.as_object_mut().ok_or("invite_not_canonical")?;
            let keys: Vec<&str> = object.keys().map(String::as_str).collect();
            if keys != ["bundle", "device_id", "invitation", "schema"] {
                return Err("invite_not_canonical");
            }
            if object.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
                return Err("invite_schema_mismatch");
            }
            let device_id = take_string(object, "device_id").ok_or("invite_device_id_invalid")?;
            let token =
                Zeroizing::new(take_string(object, "invitation").ok_or("invite_token_invalid")?);
            let mut bundle = match object.remove("bundle") {
                Some(Value::Object(bundle)) => bundle,
                _ => return Err("invite_bundle_member_invalid"),
            };
            let mut names: Vec<&str> = bundle.keys().map(String::as_str).collect();
            let mut expected = MEMBERS.to_vec();
            names.sort_unstable();
            expected.sort_unstable();
            if names != expected {
                return Err("invite_not_canonical");
            }
            let mut public = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
            for (slot, name) in public.iter_mut().zip(MEMBERS) {
                *slot = take_string(&mut bundle, name)
                    .ok_or("invite_bundle_member_invalid")?
                    .into_bytes();
            }
            let package = Self::admit(device_id, public, token)?;
            if package.encode().as_slice() != body {
                return Err("invite_not_canonical");
            }
            Ok(package)
        })();
        scrub(&mut value);
        parsed
    }

    fn admit(
        device_id: String,
        public: [Vec<u8>; 4],
        token: Zeroizing<String>,
    ) -> Result<Self, &'static str> {
        registry::validate_device_id(&device_id).map_err(|_| "invite_device_id_invalid")?;
        admit_bundle(&public)?;
        protocol::digest(&token).map_err(|_| "invite_token_invalid")?;
        Ok(Self {
            device_id,
            public,
            token,
        })
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let capacity = self
            .public
            .iter()
            .map(|member| 2 * member.len())
            .sum::<usize>()
            + 2 * self.device_id.len()
            + 2 * self.token.len()
            + 256;
        let mut out = Zeroizing::new(String::with_capacity(capacity));
        out.push_str("{\"bundle\":{");
        let mut order: Vec<usize> = (0..MEMBERS.len()).collect();
        order.sort_by_key(|index| MEMBERS[*index]);
        for (n, index) in order.into_iter().enumerate() {
            if n > 0 {
                out.push(',');
            }
            out.push_str(&json_string(MEMBERS[index]));
            out.push(':');
            let text = String::from_utf8_lossy(&self.public[index]);
            out.push_str(&json_string(&text));
        }
        out.push_str("},\"device_id\":");
        out.push_str(&json_string(&self.device_id));
        out.push_str(",\"invitation\":");
        out.push_str(&json_string(&self.token));
        out.push_str(",\"schema\":");
        out.push_str(&json_string(SCHEMA));
        out.push('}');
        let mut bytes = Zeroizing::new(Vec::with_capacity(out.len()));
        bytes.extend_from_slice(out.as_bytes());
        bytes
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn public_files(&self) -> &[Vec<u8>; 4] {
        &self.public
    }

    pub fn member_name(index: usize) -> &'static str {
        MEMBERS[index]
    }

    pub fn invitation_token(&self) -> &str {
        &self.token
    }

    /// The package the phone imports after its own server returns a profile.
    /// `profile` is the core's `bundle.json`. One CA is copied into the three
    /// CA members. The returned bytes are the canonical invite `parse` admits.
    pub fn package_from_profile(
        device_id: &str,
        profile: Vec<u8>,
        ca: Vec<u8>,
        token: &str,
    ) -> Result<Vec<u8>, &'static str> {
        let package = Self::admit(
            device_id.to_owned(),
            [profile, ca.clone(), ca.clone(), ca],
            Zeroizing::new(token.to_owned()),
        )?;
        // `encode` wipes its buffer on drop. The returned bytes are the package
        // the phone parses, and the caller wipes them after import.
        Ok(package.encode().as_slice().to_vec())
    }
}

fn admit_bundle(public: &[Vec<u8>; 4]) -> Result<(), &'static str> {
    for bytes in public {
        if bytes.is_empty()
            || bytes.len() as u64 > public_profile_file::MAX_PUBLIC_BYTES
            || std::str::from_utf8(bytes).is_err()
            || bytes
                .windows(b"PRIVATE KEY".len())
                .any(|window| window == b"PRIVATE KEY")
        {
            return Err("invite_bundle_member_invalid");
        }
    }
    let profile =
        device_bundle_profile::validate_profile(&public[0]).map_err(|_| "invite_bundle_invalid")?;
    // v4 is what a new own-server install returns. v3 stays readable so an
    // invitation that was issued before that change still enrolls. Socks-only
    // is a valid profile and is not a tunnel this phone opens.
    if !matches!(
        profile.schema.as_str(),
        "aegis_device_bundle_v3" | "aegis_device_bundle_v4"
    ) || profile.enrollment.is_none()
        || !profile.udp
        || profile.mode().map_err(|_| "invite_bundle_invalid")? != WideProductMode::FullWideTun
    {
        return Err("invite_bundle_invalid");
    }
    for bytes in &public[1..] {
        device_bundle_profile::validate_ca(bytes).map_err(|_| "invite_bundle_invalid")?;
    }
    enrollment::validate_device_ca(&public[3]).map_err(|_| "invite_bundle_invalid")?;
    Ok(())
}

fn json_string(text: &str) -> Zeroizing<String> {
    Zeroizing::new(serde_json::to_string(text).unwrap_or_default())
}

fn take_string(object: &mut serde_json::Map<String, Value>, key: &str) -> Option<String> {
    match object.remove(key) {
        Some(Value::String(text)) => Some(text),
        Some(mut other) => {
            scrub(&mut other);
            None
        }
        None => None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_and_padding_are_refused() {
        assert_eq!(
            InvitePackage::parse(b"").unwrap_err(),
            "invite_not_canonical"
        );
        assert_eq!(
            InvitePackage::parse(b"   ").unwrap_err(),
            "invite_not_canonical"
        );
        assert_eq!(
            InvitePackage::parse(b"not json").unwrap_err(),
            "invite_not_canonical"
        );
        assert_eq!(
            InvitePackage::parse(&vec![b'x'; MAX_PACKAGE_BYTES + 1]).unwrap_err(),
            "invite_oversized"
        );
        assert_eq!(
            InvitePackage::parse(
                br#"{"device_id":"a","bundle":{},"invitation":"b","schema":"aegis_device_invite_v1"}"#
            )
            .unwrap_err(),
            "invite_not_canonical"
        );
        assert_eq!(
            InvitePackage::parse(
                br#"{"bundle":{},"device_id":"phone","invitation":"tok","schema":"aegis_device_invite_v0"}"#
            )
            .unwrap_err(),
            "invite_schema_mismatch"
        );
        assert_eq!(
            InvitePackage::parse(
                br#"{"bundle":{},"device_id":"phone","invitation":"tok","schema":"aegis_device_invite_v1"} "#
            )
            .unwrap_err(),
            "invite_not_canonical"
        );
    }
}
