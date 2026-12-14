//! Программа владельца: добавить серверы в установленную группу. Следующая
//! ревизия обоих списков: новые серверы в списке серверов с центром
//! устройств группы, их записи `server` в списке устройств. Старые серверы и
//! устройства берут списки как обычно.
use super::install_plan::{ca_digest, ServerFacts};
use super::list::{DeviceEntry, DeviceList, Role};
use super::remove_servers::issued;
use super::{sign, sign_server_list, verify, verify_server_list, Error, Result};
use crate::own_fleet::{Manifest, Server, ServerRole, MAX_LIFETIME_SECS};
use crate::owner_center::OwnerCenter;

pub struct Addition {
    pub server_list: Vec<u8>,
    pub device_list: Vec<u8>,
    pub list: DeviceList,
    /// `(имя файла в ca_dir, PEM)` центров новых серверов.
    pub ca_files: Vec<(String, String)>,
}

/// `server_list` и `device_list` — последние подписанные ревизии владельца;
/// `facts` — открытые сведения новых серверов из `installer-group prepare`.
pub fn add_servers(
    center: &OwnerCenter,
    server_list: &[u8],
    device_list: &[u8],
    facts: &[ServerFacts],
    now: u64,
) -> Result<Addition> {
    let (group, owner, _) = center
        .record()
        .map_err(|_| Error::Format)?
        .public()
        .map_err(|_| Error::Format)?;
    verify_server_list(
        server_list,
        &group,
        &owner,
        now.min(issued(server_list)?),
        None,
    )?;
    let listed = verify(device_list, &owner)?;
    let value: serde_json::Value =
        serde_json::from_slice(server_list).map_err(|_| Error::Format)?;
    let mut manifest: Manifest =
        serde_json::from_value(value["manifest"].clone()).map_err(|_| Error::Format)?;
    // Центр устройств один на группу; его ключ выброшен при установке.
    let device_ca = manifest
        .servers
        .first()
        .map(|server| server.device_ca_sha256.clone())
        .ok_or(Error::Group)?;
    let mut next = listed.list().clone();
    let taken = |id: &str, spki: &str, list: &DeviceList, manifest: &Manifest| {
        manifest.servers.iter().any(|s| s.id == id)
            || list
                .devices
                .iter()
                .any(|d| d.device_id == id || d.spki_sha256 == spki)
            || list.slots.iter().any(|s| s.device_id == id)
    };
    if facts.is_empty() {
        return Err(Error::Group);
    }
    let mut ca_files: Vec<(String, String)> = Vec::new();
    for fact in facts {
        if taken(&fact.server_id, &fact.server_spki_sha256, &next, &manifest) {
            return Err(Error::Group);
        }
        let outer = ca_digest(&fact.outer_ca_pem)?;
        let inner = ca_digest(&fact.inner_ca_pem)?;
        for (pin, pem) in [(&outer, &fact.outer_ca_pem), (&inner, &fact.inner_ca_pem)] {
            let name = format!("fleet-ca-{pin}.pem");
            if !ca_files.iter().any(|(n, _)| n == &name) {
                ca_files.push((name, pem.clone()));
            }
        }
        manifest.servers.push(Server {
            id: fact.server_id.clone(),
            relay: fact.address,
            enrollment: fact.address,
            outer_server_name: fact.outer_server_name.clone(),
            inner_server_name: fact.inner_server_name.clone(),
            enrollment_server_name: fact.outer_server_name.clone(),
            outer_ca_sha256: outer,
            inner_ca_sha256: inner,
            device_ca_sha256: device_ca.clone(),
            role: ServerRole::Direct,
            exit_country: None,
        });
        next.devices.push(DeviceEntry {
            device_id: fact.server_id.clone(),
            spki_sha256: fact.server_spki_sha256.clone(),
            role: Role::Server,
            revoked: false,
        });
    }
    manifest.revision = manifest.revision.saturating_add(1);
    manifest.issued_at_unix_secs = now;
    manifest.expires_at_unix_secs = now + MAX_LIFETIME_SECS;
    next.revision = next.revision.saturating_add(1);
    next.issued_at = now;
    next.expires_at = now.saturating_add(center.policy().device_list_lifetime_secs());
    Ok(Addition {
        server_list: sign_server_list(center, manifest)?,
        device_list: sign(center, &next)?,
        list: next,
        ca_files,
    })
}
