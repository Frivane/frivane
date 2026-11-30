//! Present-but-null/invalid routes must never downgrade to the legacy mount.
use serde::{Deserialize, Deserializer};

pub fn optional<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let path = String::deserialize(deserializer)?;
    crate::enrollment_route::carrier_path(Some(&path)).map_err(serde::de::Error::custom)?;
    Ok(Some(path))
}
