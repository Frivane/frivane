use crate::{OwnerAction, OwnerReply};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSummary {
    pub device_id: String,
    pub name: Option<String>,
    pub enrolled_at_unix_secs: Option<u64>,
    pub last_renewed_at_unix_secs: Option<u64>,
    pub certificate_not_after_unix_secs: Option<u64>,
    pub revoked: bool,
    pub pending_invitation: bool,
    pub history_complete: bool,
}

pub(crate) fn name_ok(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}

pub(crate) fn reply_matches(reply: &OwnerReply, action: &OwnerAction) -> bool {
    match (reply, action) {
        (
            OwnerReply::Devices {
                schema,
                registry_generation,
                devices,
                installed_acceptance,
            },
            OwnerAction::Devices,
        ) => {
            let mut ids = std::collections::HashSet::new();
            schema == super::lifecycle::SCHEMA
                && *registry_generation > 0
                && !*installed_acceptance
                && devices.len() <= 4096
                && devices.iter().all(|d| {
                    crate::profile::device_id_ok(&d.device_id)
                        && ids.insert(&d.device_id)
                        && d.name.as_deref().is_none_or(name_ok)
                        && !d.history_complete
                })
        }
        (
            OwnerReply::NameDevice {
                schema,
                device_id,
                name,
                installed_acceptance,
            },
            OwnerAction::NameDevice {
                device_id: id,
                name: expected,
            },
        ) => {
            schema == super::lifecycle::SCHEMA
                && device_id == id
                && name == expected
                && !*installed_acceptance
        }
        _ => false,
    }
}

/// Public status text only; caller uses native scrollable/selectable text.
pub fn owner_reply_text(reply: &OwnerReply) -> String {
    match reply {
        OwnerReply::ConfigureCertificateRenewal { .. } => "Certificate renewal timer enabled; execution not yet confirmed.\n".into(),
        OwnerReply::Devices { devices, .. } => {
            let mut text = String::from("Devices / Устройства\nDates: UTC epoch; — = unavailable (legacy/pruned history).\n");
            for d in devices {
                let date = |t: Option<u64>| t.map(|t| t.to_string()).unwrap_or_else(|| "—".into());
                text.push_str(&format!("\n{} | {}\nrevoked={} pending={}\nenrolled={} renewed={} cert_expires={}\n",
                    d.device_id, d.name.as_deref().unwrap_or("—"), d.revoked, d.pending_invitation,
                    date(d.enrolled_at_unix_secs), date(d.last_renewed_at_unix_secs), date(d.certificate_not_after_unix_secs)));
            }
            if devices.is_empty() { text.push_str("No devices / Устройств пока нет.\n"); }
            text
        }
        OwnerReply::Status { certificates, package_version, .. } => {
            let mut text = match package_version { Some(v) => format!("Server version / Версия сервера: {}\nbuild={:?} floor={:?} pending={}\n",
                v.version.as_deref().unwrap_or("unknown / неизвестно"), v.build_number, v.floor_build_number, v.pending), None => String::new() };
            for c in certificates { text.push_str(&format!("{}: {} (expires UTC epoch {})\n{}\n", c.role, c.state, c.not_after_unix_secs, c.message)); }
            text
        }
        OwnerReply::RevokeDevice { device_id, .. } => format!("{device_id}: permanently revoked / отозван навсегда.\nDurable publication; live VPS ACK not observed."),
        OwnerReply::NameDevice { device_id, name, .. } => format!("{device_id}: {name}"),
    }
}
