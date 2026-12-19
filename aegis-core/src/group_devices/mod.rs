//! Подписанный список устройств группы серверов (этап 2 центра серверов).
//!
//! Владелец подписывает ключом владельца список открытых ключей устройств
//! (SHA-256 SPKI) с отметками отзыва и местами для новых устройств. Каждый
//! сервер группы хранит копию с нижней границей ревизии и пускает устройство
//! по самоподписанному сертификату, если его ключ есть в списке. Ключа выдачи
//! на серверах нет. Серверы сверяют ревизии между собой через обычный
//! внутренний TLS, своим ключом из того же списка (роль `server`).
//!
//! Явный отказ получает только ключ из списка с отметкой отзыва. Неизвестный
//! ключ и соединение без сертификата сервер ведёт одним путём.
//! См. `docs/architecture/server-center-adr.ru.md`.

#[cfg(feature = "device-enrollment")]
mod add_servers;
mod decision;
#[cfg(feature = "device-enrollment")]
pub(crate) mod dial;
mod exchange;
#[cfg(feature = "device-enrollment")]
mod install_plan;
mod invitation;
mod list;
#[cfg(feature = "device-enrollment")]
mod owner_pin;
mod promote;
#[cfg(feature = "device-enrollment")]
mod remove_servers;
#[cfg(feature = "device-enrollment")]
mod runtime;
pub mod sealed_invitation;
#[cfg(feature = "device-enrollment")]
mod server_list;
mod settings;
mod signed;
mod slots;
mod state;
mod store;
#[cfg(feature = "device-enrollment")]
mod tls;

#[cfg(feature = "device-enrollment")]
pub use add_servers::{add_servers, Addition};
pub use decision::Decision;
#[cfg(feature = "device-enrollment")]
pub use dial::{dial_neighbor, dial_over, NeighborStream};
pub use exchange::{startup_sync, sync, SyncReport, SyncRole, STARTUP_SYNC_BUDGET};
#[cfg(feature = "device-enrollment")]
pub use install_plan::{plan, InstallPlan, ServerFacts, FIRST_SLOT_SECS};
pub use invitation::{GroupInvitation, INVITATION_SCHEMA};
pub use list::{
    slot_code_sha256, DeviceEntry, DeviceList, Role, SlotEntry, CLOCK_SKEW_SECS, MAX_ENTRIES,
    SCHEMA, SLOT_MAX_SECS,
};
pub use promote::{promote, read_bindings};
#[cfg(feature = "device-enrollment")]
pub use remove_servers::{remove_servers, Removal};
#[cfg(feature = "device-enrollment")]
pub use runtime::{GroupLease, GroupRuntime, GroupTasks, Identity};
#[cfg(feature = "device-enrollment")]
pub use server_list::{neighbors_of, sign_server_list, verify_server_list, ServerList};
pub use settings::{GroupSettings, NeighborSettings};
pub use signed::{sign, verify, VerifiedList, MAX_DOCUMENT_BYTES};
pub use slots::{Binding, ClaimOutcome, Conflict, SlotBook, SLOT_CODE_LEN, SLOT_MAX_FAILURES};
pub use state::{Accepted, GroupState, SharedState};
pub use store::GroupStore;
#[cfg(feature = "device-enrollment")]
pub(crate) use tls::discard_claim;
#[cfg(feature = "device-enrollment")]
pub use tls::{
    conclude, conclude_saving, self_signed_identity, spki_sha256, write_claim, ClaimReply,
    ConcealTiming, GroupVerifier, Outcome, CLAIM_MAGIC, CONCEAL_QUANTUM,
};

/// Ошибки не несут ни кодов мест, ни ключей.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("group device list has an invalid format")]
    Format,
    #[error("group device list signature is invalid")]
    Signature,
    #[error("group device list belongs to another group")]
    Group,
    #[error("group device list lifetime is outside 1..=30 days")]
    Lifetime,
    #[error("group device list is not valid yet")]
    NotYetValid,
    #[error("group device list has expired")]
    Expired,
    #[error("group device list revision is below the accepted floor")]
    Stale,
    #[error("group device list exceeds its limits")]
    Limit,
    #[error("owner key refused to sign")]
    Signing,
    #[error("group exchange protocol violation")]
    Protocol,
    #[error("group state store failed: {0}")]
    Store(&'static str),
    #[error("group neighbor CA file is missing or does not match its pin")]
    NeighborCa,
}

pub type Result<T> = std::result::Result<T, Error>;

fn strict_hex(text: &str, length: usize) -> Result<Vec<u8>> {
    if text.len() != 2 * length
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Format);
    }
    hex::decode(text).map_err(|_| Error::Format)
}

fn hex32(text: &str) -> Result<[u8; 32]> {
    strict_hex(text, 32)?.try_into().map_err(|_| Error::Format)
}

#[cfg(all(test, feature = "device-enrollment"))]
mod add_servers_tests;
#[cfg(test)]
mod exchange_tests;
#[cfg(all(test, feature = "device-enrollment"))]
mod install_plan_tests;
#[cfg(test)]
mod list_tests;
#[cfg(test)]
mod promote_tests;
#[cfg(all(test, feature = "device-enrollment"))]
mod remove_servers_tests;
#[cfg(all(test, feature = "device-enrollment"))]
#[path = "server_list_tests.rs"]
mod server_list_tests;
#[cfg(test)]
mod slots_tests;
#[cfg(test)]
mod state_tests;
#[cfg(test)]
mod test_support;
#[cfg(all(test, feature = "device-enrollment"))]
mod tls_tests;
