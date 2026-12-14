//! Программа владельца: закреплённые места становятся записями устройств.
//!
//! Сервер закрепляет ключ за местом и рассылает закрепление соседям; без
//! подписи владельца оно живёт не дольше места. Владелец берёт закрепления с
//! любого сервера (`state_dir/device-slots.json`), переносит их в следующую
//! ревизию своей подписью и убирает эти места. Сгоревшие места и закрепления
//! без места в списке не переносятся.
use super::list::{DeviceEntry, DeviceList, Role};
use super::slots::{Binding, SlotBook};
use super::Result;
use crate::owner_center::GroupPolicy;

/// Закрепления, которые видит сервер (его `device-slots.json`).
pub fn read_bindings(slots_json: &[u8]) -> Result<Vec<Binding>> {
    let book: SlotBook = serde_json::from_slice(slots_json).map_err(|_| super::Error::Format)?;
    Ok(book
        .bindings()
        .iter()
        .filter(|binding| !book.burned().contains(&binding.device_id))
        .cloned()
        .collect())
}

/// Следующая ревизия: каждое закрепление живого места — запись устройства.
/// Возвращает список и перенесённые `device_id`.
pub fn promote(
    list: &DeviceList,
    bindings: &[Binding],
    now: u64,
    policy: GroupPolicy,
) -> Result<(DeviceList, Vec<String>)> {
    let mut next = list.clone();
    next.revision = list.revision.saturating_add(1);
    next.issued_at = now;
    next.expires_at = now.saturating_add(policy.device_list_lifetime_secs());
    let mut moved = Vec::new();
    for binding in bindings {
        let Some(slot) = list.slot(&binding.device_id) else {
            continue;
        };
        if slot.expires_at <= now || list.devices.iter().any(|d| d.device_id == slot.device_id) {
            continue;
        }
        next.devices.push(DeviceEntry {
            device_id: binding.device_id.clone(),
            spki_sha256: binding.spki_sha256.clone(),
            role: Role::Device,
            revoked: false,
        });
        next.slots.retain(|s| s.device_id != binding.device_id);
        moved.push(binding.device_id.clone());
    }
    // Истёкшие места владелец тоже убирает.
    next.slots.retain(|slot| slot.expires_at > now);
    next.validate()?;
    Ok((next, moved))
}
