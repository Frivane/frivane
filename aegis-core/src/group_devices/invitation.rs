//! Приглашение группы: всё, что новое устройство получает от владельца.
use crate::owner_center::CenterRecord;
use serde::{Deserialize, Serialize};

pub const INVITATION_SCHEMA: &str = "aegis.group-invitation.v1";

/// Что владелец отдаёт одному новому устройству. `code` — секрет: кто
/// держит его, может занять место, пока этого не сделало устройство.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupInvitation {
    pub schema: String,
    pub owner: CenterRecord,
    /// Подписанный список серверов v2, точные байты (UTF-8 JSON).
    pub server_list: String,
    /// Центры серверов (PEM) по отпечаткам списка.
    pub ca_pems: Vec<String>,
    /// Центр устройств группы (PEM) — только ради формата `own_fleet`; его
    /// отпечаток стоит в списке серверов.
    pub device_ca_pem: String,
    pub device_id: String,
    /// Одноразовый код места, 32 байта в нижнем hex.
    pub code: String,
}
