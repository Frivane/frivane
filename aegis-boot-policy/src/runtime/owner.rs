use super::{digest, elf::Abi};
use crate::{files::Root, lexical::uuid, need, profile, refused, state, RUNTIME_PROTOCOL};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::{fmt, io};

pub(super) fn hash_text(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    pub protocol: String,
    pub binary_sha256: String,
    pub abi: Abi,
    pub owner_binding_sha256: String,
}

pub(super) struct Owner {
    pub raw: Vec<u8>,
    value: Value,
    pub binding: String,
    pub pin: Option<Pin>,
}

fn identity(value: &Value) -> io::Result<(String, BTreeMap<String, String>)> {
    if value["boot_profile"] == crate::debian13::PROFILE {
        return crate::debian13::policy::owner_identity(value);
    }
    let files = profile::files(value)?;
    need(
        value["schema"] == "aegis_initrd_policy_owner_v1"
            && value["detector"].is_object()
            && value["before"].is_object()
            && value["images"].is_object()
            && value["backups"].is_object(),
    )?;
    let boot = value["applied_boot_id"].as_str().ok_or_else(refused)?;
    need(uuid(boot))?;
    let owned: BTreeMap<String, String> =
        serde_json::from_value(value["owned"].clone()).map_err(|_| refused())?;
    need(
        owned.len() == files.len()
            && files
                .iter()
                .all(|path| owned.get(*path).is_some_and(|hash| hash_text(hash))),
    )?;
    let binding = digest(&serde_json::to_vec(&(
        "aegis_boot_policy_runtime_owner_v1",
        &value["boot_profile"],
        boot,
        &owned,
    ))?);
    Ok((binding, owned))
}

impl Owner {
    pub(super) fn helper_hash(&self) -> io::Result<&str> {
        self.value["owned"]["/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py"]
            .as_str()
            .filter(|value| hash_text(value))
            .ok_or_else(refused)
    }

    pub(super) fn load(root: &Root) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let (directory, _) = root.parent(state::MANIFEST)?;
        need(directory.metadata()?.mode() & 0o7777 == 0o700)?;
        let raw = root.read(state::MANIFEST, 4 << 20)?;
        let Strict(value) = serde_json::from_slice(&raw).map_err(|_| refused())?;
        let (binding, owned) = identity(&value)?;
        let pin: Option<Pin> = value
            .get("removal_runtime")
            .map(|pin| serde_json::from_value(pin.clone()).map_err(|_| refused()))
            .transpose()?;
        if let Some(pin) = &pin {
            need(
                pin.protocol == RUNTIME_PROTOCOL
                    && hash_text(&pin.binary_sha256)
                    && pin.owner_binding_sha256 == binding
                    && pin.abi == Abi::host()?,
            )?;
            need(matches!(
                value["phase"].as_str(),
                Some(
                    "building"
                        | "awaiting_reboot"
                        | "active"
                        | "uninstalling"
                        | "removed"
                        | "rolling_back"
                        | "rolled_back"
                )
            ))?;
        } else {
            need(matches!(
                value["phase"].as_str(),
                Some("active" | "awaiting_reboot")
            ))?;
            let files = profile::files(&value)?;
            for (path, hash) in owned {
                let mode = profile::mode(files, &path);
                need(digest(&root.read_mode(&path, profile::limit(&path), mode)?) == hash)?;
            }
        }
        Ok(Self {
            raw,
            value,
            binding,
            pin,
        })
    }

    pub(super) fn bind(&self, hash: &str, abi: Abi) -> io::Result<Vec<u8>> {
        let pin = Pin {
            protocol: RUNTIME_PROTOCOL.to_owned(),
            binary_sha256: hash.to_owned(),
            abi,
            owner_binding_sha256: self.binding.clone(),
        };
        if let Some(prior) = &self.pin {
            need(prior == &pin)?;
        }
        let mut value = self.value.clone();
        value
            .as_object_mut()
            .ok_or_else(refused)?
            .insert("removal_runtime".into(), serde_json::to_value(pin)?);
        let mut raw = serde_json::to_vec(&value)?;
        raw.push(b'\n');
        need(raw.len() <= 4 << 20)?;
        Ok(raw)
    }
}

// Preserve arbitrary existing owner fields while rejecting duplicate keys at
// every level. A transition must never normalise malformed evidence into trust.
pub(super) fn unique(raw: &[u8]) -> io::Result<Value> {
    serde_json::from_slice::<Strict>(raw)
        .map(|value| value.0)
        .map_err(|_| refused())
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Unique;
        impl<'de> Visitor<'de> for Unique {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unique JSON")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Strict(Value::Number(n)))
                    .ok_or_else(|| E::custom("nonfinite JSON"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Strict, A::Error> {
                let mut values = Vec::new();
                while let Some(Strict(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(Strict(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((key, Strict(value))) = map.next_entry::<String, Strict>()? {
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(Strict(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(Unique)
    }
}
