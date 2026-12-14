//! Создание группы с обязательной проверенной копией, открытие и восстановление.
//!
//! `CenterDraft` живёт только в памяти. Записать его в хранилище можно только
//! с `VerifiedBackup`: его даёт лишь успешная расшифровка копии этого же ключа.
//! Потеря ключа без копии — потеря группы: нужна новая группа и новое
//! приглашение каждому устройству.
use super::{
    backup, secret, BackupPassword, Error, GroupId, GroupPolicy, OwnerKey, OwnerKeyStore,
    OwnerPublic, OwnerSignature, Result, MAX_BACKUP_BYTES,
};
use crate::mldsa65::{self, Domain};
use serde::{Deserialize, Serialize};
use std::path::Path;

const RECORD_SCHEMA: &str = "aegis.owner-center.v1";

/// Новый центр до проверки копии. В хранилище его не записать.
#[derive(Debug)]
pub struct CenterDraft {
    key: OwnerKey,
    policy: GroupPolicy,
    group: GroupId,
}

/// Доказательство: копия этого ключа расшифрована и сверена. Создаётся только здесь.
#[derive(Debug)]
pub struct VerifiedBackup {
    group: GroupId,
}

/// Рабочий центр: ключ записан в хранилище этого компьютера.
#[derive(Debug)]
pub struct OwnerCenter {
    key: OwnerKey,
    policy: GroupPolicy,
    group: GroupId,
}

/// Открытая запись о центре для настроек программы. Ключей в ней нет.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CenterRecord {
    pub schema: String,
    pub group_id: String,
    pub ed25519_public: String,
    pub mldsa65_public: String,
    pub device_list_lifetime_secs: u64,
}

impl CenterDraft {
    pub fn generate(policy: GroupPolicy) -> Result<Self> {
        Self::with_key(OwnerKey::generate()?, policy)
    }

    /// Ключи из каталога владельца флота: прежние закрепления доверия остаются.
    pub fn from_fleet_keys(
        ed25519_pkcs8: &[u8],
        mldsa65_private: &[u8],
        policy: GroupPolicy,
    ) -> Result<Self> {
        Self::with_key(
            OwnerKey::from_parts(ed25519_pkcs8, mldsa65_private)?,
            policy,
        )
    }

    fn with_key(key: OwnerKey, policy: GroupPolicy) -> Result<Self> {
        let group = key.group_id()?;
        Ok(Self { key, policy, group })
    }

    pub fn group_id(&self) -> &GroupId {
        &self.group
    }

    pub fn public(&self) -> Result<OwnerPublic> {
        self.key.public()
    }

    pub fn seal_backup(&self, password: &BackupPassword) -> Result<Vec<u8>> {
        backup::seal(&secret::encode(&self.key, self.policy)?, password)
    }

    /// Только для тестов: допустимый минимум параметров вместо 256 МиБ.
    #[cfg(test)]
    pub(super) fn seal_backup_with(
        &self,
        password: &BackupPassword,
        params: super::KdfParams,
    ) -> Result<Vec<u8>> {
        backup::seal_with(&secret::encode(&self.key, self.policy)?, password, params)
    }

    /// Новый файл 0600 (существующий не заменяется), затем чтение с диска и проверка.
    pub fn write_backup(&self, path: &Path, password: &BackupPassword) -> Result<VerifiedBackup> {
        let bytes = self.seal_backup(password)?;
        match crate::secret_file::write_private_new(path, &bytes) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::Store("backup_file_exists"))
            }
            Err(_) => return Err(Error::Store("backup_file_write_failed")),
        }
        self.verify_backup_file(path, password)
    }

    pub fn verify_backup_file(
        &self,
        path: &Path,
        password: &BackupPassword,
    ) -> Result<VerifiedBackup> {
        self.verify_backup(&read_backup(path)?, password)
    }

    /// Расшифровать в памяти и сверить открытые ключи и параметры группы.
    pub fn verify_backup(&self, bytes: &[u8], password: &BackupPassword) -> Result<VerifiedBackup> {
        let (restored, policy) = secret::decode(&backup::open(bytes, password)?)?;
        if restored.public()? != self.key.public()? || policy != self.policy {
            return Err(Error::BackupMismatch);
        }
        Ok(VerifiedBackup {
            group: self.group.clone(),
        })
    }

    /// Группа появляется только здесь и только с проверенной копией этого ключа.
    pub fn commit(self, store: &dyn OwnerKeyStore, proof: VerifiedBackup) -> Result<OwnerCenter> {
        if proof.group != self.group {
            return Err(Error::BackupMismatch);
        }
        persist(store, &self.key, self.policy, &self.group)?;
        Ok(OwnerCenter {
            key: self.key,
            policy: self.policy,
            group: self.group,
        })
    }
}

impl OwnerCenter {
    /// Только для тестов других модулей: центр без хранилища и без копии.
    #[cfg(test)]
    pub(crate) fn for_tests(policy: GroupPolicy) -> Result<Self> {
        let key = OwnerKey::generate()?;
        let group = key.group_id()?;
        Ok(Self { key, policy, group })
    }

    pub fn open(store: &dyn OwnerKeyStore, group: &GroupId) -> Result<Self> {
        let stored = store.load(group)?.ok_or(Error::Missing)?;
        let (key, policy) = secret::decode(&stored)?;
        if key.group_id()? != *group {
            return Err(Error::Format);
        }
        Ok(Self {
            key,
            policy,
            group: group.clone(),
        })
    }

    /// Восстановление на другом компьютере. Тот же ключ уже записан — не ошибка.
    pub fn restore(
        bytes: &[u8],
        password: &BackupPassword,
        store: &dyn OwnerKeyStore,
    ) -> Result<Self> {
        let (key, policy) = secret::decode(&backup::open(bytes, password)?)?;
        let group = key.group_id()?;
        persist(store, &key, policy, &group)?;
        Ok(Self { key, policy, group })
    }

    pub fn restore_file(
        path: &Path,
        password: &BackupPassword,
        store: &dyn OwnerKeyStore,
    ) -> Result<Self> {
        Self::restore(&read_backup(path)?, password, store)
    }

    pub fn group_id(&self) -> &GroupId {
        &self.group
    }

    pub fn public(&self) -> Result<OwnerPublic> {
        self.key.public()
    }

    pub fn policy(&self) -> GroupPolicy {
        self.policy
    }

    /// Ещё одна копия, например на второй носитель.
    pub fn seal_backup(&self, password: &BackupPassword) -> Result<Vec<u8>> {
        backup::seal(&secret::encode(&self.key, self.policy)?, password)
    }

    pub fn sign(
        &self,
        ed25519_domain: Domain<'_>,
        mldsa65_domain: Domain<'_>,
        message: &[u8],
    ) -> Result<OwnerSignature> {
        self.key.sign(ed25519_domain, mldsa65_domain, message)
    }

    pub fn record(&self) -> Result<CenterRecord> {
        let public = self.public()?;
        Ok(CenterRecord {
            schema: RECORD_SCHEMA.to_owned(),
            group_id: self.group.as_str().to_owned(),
            ed25519_public: hex::encode(public.ed25519),
            mldsa65_public: hex::encode(public.mldsa65.as_slice()),
            device_list_lifetime_secs: self.policy.device_list_lifetime_secs(),
        })
    }
}

impl CenterRecord {
    /// Открытые ключи, сверенные с идентификатором группы.
    pub fn public(&self) -> Result<(GroupId, OwnerPublic, GroupPolicy)> {
        if self.schema != RECORD_SCHEMA {
            return Err(Error::Format);
        }
        let ed25519 = strict_hex(&self.ed25519_public, 32)?;
        let mldsa65 = strict_hex(&self.mldsa65_public, mldsa65::PUBLIC_KEY_LEN)?;
        let public = OwnerPublic {
            ed25519: ed25519.try_into().map_err(|_| Error::Format)?,
            mldsa65: Box::new(mldsa65.try_into().map_err(|_| Error::Format)?),
        };
        let group = GroupId::parse(&self.group_id)?;
        if public.group_id() != group {
            return Err(Error::Format);
        }
        let policy = GroupPolicy::new(self.device_list_lifetime_secs)?;
        Ok((group, public, policy))
    }
}

/// Записать, если записи нет; та же запись — успех; другая — `Exists`.
/// После записи читается обратно и сверяется побайтно.
fn persist(
    store: &dyn OwnerKeyStore,
    key: &OwnerKey,
    policy: GroupPolicy,
    group: &GroupId,
) -> Result<()> {
    let secret = secret::encode(key, policy)?;
    if let Some(existing) = store.load(group)? {
        return if existing.as_slice() == secret.as_slice() {
            Ok(())
        } else {
            Err(Error::Exists)
        };
    }
    store.insert_new(group, &secret)?;
    match store.load(group)? {
        Some(readback) if readback.as_slice() == secret.as_slice() => Ok(()),
        _ => Err(Error::Store("owner_key_readback_mismatch")),
    }
}

/// Копия зашифрована, поэтому права файла не проверяются: на другом компьютере
/// она приходит с флешки или из облака с обычными правами. Только обычный файл
/// и предел размера.
fn read_backup(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let unreadable = |_| Error::Store("backup_file_unreadable");
    let file = std::fs::File::open(path).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(Error::Store("backup_file_unreadable"));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_BACKUP_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err(Error::Damaged);
    }
    Ok(bytes)
}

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
