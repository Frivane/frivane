//! Owner-visible public membership. Labels never participate in authorization.
use super::*;
use std::collections::BTreeMap;
use std::path::Path;

const LABELS: &str = "/var/lib/aegis-own/device-names.json";

pub(super) fn report(installed: &installed::Installed) -> anyhow::Result<Value> {
    let issuer = Issuer::open_cancellation(&installed.authority.issuer)?;
    let tx = registry::RegistryTransaction::begin(Path::new(installed::REGISTRY))?;
    let snapshot = tx.load()?;
    anyhow::ensure!(
        snapshot.devices.len() + snapshot.invitations.len() <= 4096,
        "owner inventory exceeds bounded response; explicit inventory migration required"
    );
    let labels = labels(Path::new(LABELS))?;
    let mut cancelled = std::collections::BTreeSet::new();
    for invitation in &snapshot.invitations {
        if tx.enrollment_cancellation(&invitation.device_id)?.is_some() {
            cancelled.insert(invitation.device_id.clone());
        }
    }
    // Do not hold the authorization writer lock during receipt signature IO.
    drop(tx);
    let times = issuer.owner_receipt_times()?;
    anyhow::ensure!(
        registry::DeviceRegistry::load(Path::new(installed::REGISTRY))?.generation
            == snapshot.generation,
        "registry changed while reading owner history; retry devices"
    );
    Ok(
        json!({"schema":SCHEMA,"action":"devices","registry_generation":snapshot.generation,
        "devices":rows(&snapshot, &labels, &times, &cancelled),"installed_acceptance":false}),
    )
}

fn labels(path: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    if let Err(error) = std::fs::symlink_metadata(path) {
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(BTreeMap::new());
        }
        return Err(error.into());
    }
    let result: BTreeMap<String, String> =
        serde_json::from_slice(&aegis_core::secret_file::read_config(path, 1024 * 1024)?)?;
    anyhow::ensure!(result.len() <= 4096, "device label count exceeded");
    for (id, name) in &result {
        registry::validate_device_id(id)?;
        validate_name(name)?;
    }
    Ok(result)
}

fn validate_name(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control),
        "invalid device display name"
    );
    Ok(())
}

pub(super) fn name_device(id: &str, name: &str) -> anyhow::Result<Value> {
    registry::validate_device_id(id)?;
    validate_name(name)?;
    let tx = registry::RegistryTransaction::begin(Path::new(installed::REGISTRY))?;
    let snapshot = tx.load()?;
    anyhow::ensure!(
        snapshot.devices.iter().any(|d| d.device_id == id)
            || snapshot.invitations.iter().any(|i| i.device_id == id),
        "unknown device identifier"
    );
    save_label(Path::new(LABELS), id, name)?;
    Ok(
        json!({"schema":SCHEMA,"action":"name-device","device_id":id,"name":name,
        "installed_acceptance":false}),
    )
}

fn save_label(path: &Path, id: &str, name: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut values = labels(path)?;
    anyhow::ensure!(
        values.contains_key(id) || values.len() < 4096,
        "device labels full"
    );
    values.insert(id.into(), name.into());
    let parent = aegis_core::secret_file::trusted_parent(path)?;
    let mut file = tempfile::NamedTempFile::new_in(&parent)?;
    file.write_all(&serde_json::to_vec(&values)?)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    aegis_core::secret_file::sync_directory(&parent)?;
    Ok(())
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptTimes {
    pub(crate) enrolled: Option<u64>,
    pub(crate) renewed: Option<u64>,
}

fn rows(
    snapshot: &registry::DeviceRegistry,
    labels: &BTreeMap<String, String>,
    times: &BTreeMap<String, ReceiptTimes>,
    cancelled: &std::collections::BTreeSet<String>,
) -> Vec<Value> {
    let mut ids: std::collections::BTreeSet<_> =
        snapshot.devices.iter().map(|d| &d.device_id).collect();
    ids.extend(snapshot.invitations.iter().map(|i| &i.device_id));
    ids.into_iter()
        .map(|id| {
            let device = snapshot.devices.iter().find(|d| d.device_id == *id);
            let pending = snapshot
                .invitations
                .iter()
                .any(|i| i.device_id == *id && !i.consumed);
            let history = times.get(id);
            json!({"device_id":id,"name":labels.get(id),
            "enrolled_at_unix_secs":history.and_then(|t| t.enrolled),
            "last_renewed_at_unix_secs":history.and_then(|t| t.renewed),
            "certificate_not_after_unix_secs":device.map(|d| d.not_after_unix_secs),
            "revoked":device.is_some_and(|d| d.revoked) || cancelled.contains(id),
            "pending_invitation":pending,
            "history_complete":false})
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownserver_os06_inventory_includes_named_pending_revoked_and_unknown_legacy_dates() {
        let mut snapshot = registry::DeviceRegistry::new(100, 900).unwrap();
        snapshot.devices.push(registry::DeviceRecord {
            device_id: "phone".into(),
            certificate_sha256: "ab".repeat(32),
            not_after_unix_secs: 1000,
            revoked: true,
        });
        snapshot.invitations.push(registry::InvitationRecord {
            device_id: "pending".into(),
            token_sha256: "cd".repeat(32),
            expires_unix_secs: 200,
            consumed: false,
            purpose: registry::InvitationPurpose::Enroll,
            expected_profile_sha256: None,
        });
        let labels = BTreeMap::from([("phone".into(), "Lost phone".into())]);
        let result = rows(&snapshot, &labels, &BTreeMap::new(), &Default::default());
        assert_eq!(result.len(), 2);
        let phone = result.iter().find(|r| r["device_id"] == "phone").unwrap();
        assert_eq!(phone["name"], "Lost phone");
        assert_eq!(phone["revoked"], true);
        assert!(phone["enrolled_at_unix_secs"].is_null());
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains(&"cd".repeat(32)));
    }
}
