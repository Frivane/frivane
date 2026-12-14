//! Программа владельца: убрать серверы из группы. Следующая ревизия обоих
//! списков: в списке серверов их больше нет, их записи `server` в списке
//! устройств отозваны. Оставшиеся серверы берут списки как обычно, соседи
//! перестают ходить к убранным, устройства — тоже.
use super::list::{DeviceList, Role};
use super::{sign, sign_server_list, verify, verify_server_list, Error, Result};
use crate::own_fleet::{Manifest, MAX_LIFETIME_SECS};
use crate::owner_center::OwnerCenter;

pub struct Removal {
    pub server_list: Vec<u8>,
    pub device_list: Vec<u8>,
    pub list: DeviceList,
}

/// `server_list` и `device_list` — последние подписанные ревизии владельца.
pub fn remove_servers(
    center: &OwnerCenter,
    server_list: &[u8],
    device_list: &[u8],
    ids: &[&str],
    now: u64,
) -> Result<Removal> {
    let (group, owner, _) = center
        .record()
        .map_err(|_| Error::Format)?
        .public()
        .map_err(|_| Error::Format)?;
    // Подписи владельца проверяются до любых изменений; срок списка серверов
    // здесь не важен: его заменяет следующая ревизия.
    let fleet = verify_server_list(
        server_list,
        &group,
        &owner,
        now.min(issued(server_list)?),
        None,
    )?;
    let listed = verify(device_list, &owner)?;
    if ids.is_empty()
        || ids
            .iter()
            .any(|id| !fleet.servers().iter().any(|s| s.id == *id))
    {
        return Err(Error::Group);
    }
    let value: serde_json::Value =
        serde_json::from_slice(server_list).map_err(|_| Error::Format)?;
    let mut manifest: Manifest =
        serde_json::from_value(value["manifest"].clone()).map_err(|_| Error::Format)?;
    manifest
        .servers
        .retain(|server| !ids.contains(&server.id.as_str()));
    if manifest.servers.is_empty() {
        return Err(Error::Group);
    }
    manifest.revision = manifest.revision.saturating_add(1);
    manifest.issued_at_unix_secs = now;
    manifest.expires_at_unix_secs = now + MAX_LIFETIME_SECS;
    let mut next = listed.list().clone();
    next.revision = next.revision.saturating_add(1);
    next.issued_at = now;
    next.expires_at = now.saturating_add(center.policy().device_list_lifetime_secs());
    for entry in next.devices.iter_mut() {
        if entry.role == Role::Server && ids.contains(&entry.device_id.as_str()) {
            entry.revoked = true;
        }
    }
    Ok(Removal {
        server_list: sign_server_list(center, manifest)?,
        device_list: sign(center, &next)?,
        list: next,
    })
}

pub(super) fn issued(server_list: &[u8]) -> Result<u64> {
    let value: serde_json::Value =
        serde_json::from_slice(server_list).map_err(|_| Error::Format)?;
    value["manifest"]["issued_at_unix_secs"]
        .as_u64()
        .ok_or(Error::Format)
}
