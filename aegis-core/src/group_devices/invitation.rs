//! Приглашение группы: всё, что новое устройство получает от владельца.
use crate::owner_center::CenterRecord;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const INVITATION_SCHEMA: &str = "aegis.group-invitation.v1";

/// Что владелец отдаёт одному новому устройству. `code` — секрет: кто
/// держит его, может занять место, пока этого не сделало устройство.
#[derive(Clone, Serialize, Deserialize)]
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
    #[serde(
        serialize_with = "serialize_code",
        deserialize_with = "deserialize_code"
    )]
    pub code: Zeroizing<String>,
}

fn serialize_code<S: serde::Serializer>(code: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(code)
}

fn deserialize_code<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(input).map(Zeroizing::new)
}

impl std::fmt::Debug for GroupInvitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupInvitation")
            .field("schema", &self.schema)
            .field("device_id", &self.device_id)
            .field("code", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}
