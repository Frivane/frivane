//! Содержимое списка устройств и его проверка без подписи и без времени.
use super::{hex32, Error, Result};
use crate::owner_center::{GroupId, GroupPolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const SCHEMA: &str = "aegis.group-devices.v1";
/// Записи и места вместе. Около 40 КиБ, меньше предела документа.
pub const MAX_ENTRIES: usize = 256;
/// Место для нового устройства живёт не дольше 7 дней от подписи.
pub const SLOT_MAX_SECS: u64 = 7 * crate::owner_center::DAY_SECS;
/// Допуск часов при проверке `issued_at`.
pub const CLOCK_SKEW_SECS: u64 = 300;
const MAX_DEVICE_ID_LEN: usize = 64;
const SLOT_CODE_DOMAIN: &[u8] = b"AEGIS-GROUP-SLOT-CODE-V1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Обычное устройство: получает туннель.
    Device,
    /// Сервер группы: только сверка ревизий с соседом.
    Server,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEntry {
    pub device_id: String,
    /// SHA-256 DER SubjectPublicKeyInfo, строчный hex.
    pub spki_sha256: String,
    pub role: Role,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotEntry {
    pub device_id: String,
    /// [`slot_code_sha256`] одноразового кода приглашения, строчный hex.
    pub code_sha256: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceList {
    pub schema: String,
    pub group_id: String,
    pub revision: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub devices: Vec<DeviceEntry>,
    pub slots: Vec<SlotEntry>,
}

/// Хэш кода места под своим доменом. Код — 32 случайных байта приглашения.
pub fn slot_code_sha256(code: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(SLOT_CODE_DOMAIN);
    hash.update(code);
    hash.finalize().into()
}

impl DeviceList {
    /// Черновик следующей ревизии со сроком из параметра группы.
    pub fn draft(group: &GroupId, revision: u64, now: u64, policy: GroupPolicy) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            group_id: group.as_str().to_owned(),
            revision,
            issued_at: now,
            expires_at: now.saturating_add(policy.device_list_lifetime_secs()),
            devices: Vec::new(),
            slots: Vec::new(),
        }
    }

    /// Всё, что проверяется без подписи и без часов.
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA {
            return Err(Error::Format);
        }
        GroupId::parse(&self.group_id).map_err(|_| Error::Format)?;
        if self.revision == 0 {
            return Err(Error::Format);
        }
        let lifetime = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or(Error::Lifetime)?;
        if !(GroupPolicy::MIN_DEVICE_LIST_LIFETIME_SECS
            ..=GroupPolicy::MAX_DEVICE_LIST_LIFETIME_SECS)
            .contains(&lifetime)
        {
            return Err(Error::Lifetime);
        }
        if self.devices.len() + self.slots.len() > MAX_ENTRIES {
            return Err(Error::Limit);
        }
        let mut ids = HashSet::new();
        let mut keys = HashSet::new();
        for device in &self.devices {
            check_device_id(&device.device_id)?;
            if !ids.insert(device.device_id.as_str()) || !keys.insert(hex32(&device.spki_sha256)?) {
                return Err(Error::Format);
            }
        }
        let mut codes = HashSet::new();
        let slot_end = self
            .issued_at
            .saturating_add(SLOT_MAX_SECS)
            .min(self.expires_at);
        for slot in &self.slots {
            check_device_id(&slot.device_id)?;
            if !ids.insert(slot.device_id.as_str())
                || !codes.insert(hex32(&slot.code_sha256)?)
                || slot.expires_at <= self.issued_at
                || slot.expires_at > slot_end
            {
                return Err(Error::Format);
            }
        }
        Ok(())
    }

    pub fn entry_by_spki(&self, spki: &[u8; 32]) -> Option<&DeviceEntry> {
        let text = hex::encode(spki);
        self.devices.iter().find(|entry| entry.spki_sha256 == text)
    }

    pub fn slot(&self, device_id: &str) -> Option<&SlotEntry> {
        self.slots.iter().find(|slot| slot.device_id == device_id)
    }

    /// Серверы группы, кроме `self_id`.
    pub fn neighbors<'a>(&'a self, self_id: &'a str) -> impl Iterator<Item = &'a DeviceEntry> {
        self.devices.iter().filter(move |entry| {
            entry.role == Role::Server && !entry.revoked && entry.device_id != self_id
        })
    }
}

/// 1..=64 символа: строчные латинские буквы, цифры, `-`.
fn check_device_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > MAX_DEVICE_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::Format);
    }
    Ok(())
}
