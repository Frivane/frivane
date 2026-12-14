//! Центр серверов владельца: один ключ владельца на группу серверов.
//!
//! Ключ владельца (Ed25519 + ML-DSA-65) подписывает списки серверов и
//! устройств группы. Он живёт только на компьютере владельца, в хранилище
//! «только этот компьютер», и в запасной копии под паролем. Группа создаётся
//! только после того, как копия записана и проверена расшифровкой в памяти.
//! Сеть, сервер, списки и экран сюда не входят: это следующие этапы.
//! См. `docs/architecture/server-center-adr.ru.md`.

mod backup;
mod center;
mod key;
#[cfg(target_os = "macos")]
mod keychain_macos;
mod policy;
mod secret;
mod store;

pub use backup::{BackupPassword, KdfParams, MAX_BACKUP_BYTES, MIN_PASSWORD_CHARS};
pub use center::{CenterDraft, CenterRecord, OwnerCenter, VerifiedBackup};
pub use key::{GroupId, OwnerKey, OwnerPublic, OwnerSignature, ED25519_SIGNATURE_LEN};
#[cfg(target_os = "macos")]
pub use keychain_macos::ThisDeviceKeychain;
pub use policy::{GroupPolicy, DAY_SECS};
pub use store::{OwnerKeyStore, PrivateFileStore};

/// Ошибки не содержат ни ключей, ни пароля, ни расшифрованных данных.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("owner key operation failed")]
    Crypto,
    #[error("owner backup or stored key has an invalid format")]
    Format,
    #[error("owner backup file is damaged")]
    Damaged,
    #[error("wrong backup password or modified backup")]
    WrongPassword,
    #[error("backup password is too short or too long")]
    WeakPassword,
    #[error("backup key derivation parameters are outside the accepted range")]
    KdfParams,
    #[error("group policy is outside the accepted range")]
    Policy,
    #[error("backup does not belong to this owner key")]
    BackupMismatch,
    #[error("a different owner key is already stored for this group")]
    Exists,
    #[error("owner key is not stored on this computer")]
    Missing,
    #[error("owner key store refused: {0}")]
    Store(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod backup_tests;
#[cfg(test)]
mod center_tests;
#[cfg(test)]
mod key_tests;
#[cfg(all(test, target_os = "macos"))]
mod keychain_macos_tests;
#[cfg(test)]
mod store_tests;
