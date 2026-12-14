//! Где хранится закрытая часть центра на этом компьютере.
use super::{secret::MAX_SECRET_LEN, Error, GroupId, Result};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Хранилище никогда не заменяет уже записанный ключ. Выбор хранилища явный:
/// отказ связки ключей не переводит ключ в файл.
pub trait OwnerKeyStore {
    /// `None`, если для группы ничего не записано.
    fn load(&self, group: &GroupId) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Только новое: если запись уже есть, `Error::Exists`.
    fn insert_new(&self, group: &GroupId, secret: &[u8]) -> Result<()>;
}

/// Файл с правами 0600 в каталоге владельца. Защищают только права доступа,
/// копия диска читается целиком. Для Linux и тестов, не замена связки Mac.
pub struct PrivateFileStore {
    directory: PathBuf,
}

impl PrivateFileStore {
    pub fn new(directory: &Path) -> Result<Self> {
        if !directory.is_absolute() {
            return Err(Error::Store("owner_key_directory_not_absolute"));
        }
        Ok(Self {
            directory: directory.to_path_buf(),
        })
    }

    fn path(&self, group: &GroupId) -> PathBuf {
        self.directory.join(format!("owner-{}.key", group.as_str()))
    }
}

impl OwnerKeyStore for PrivateFileStore {
    fn load(&self, group: &GroupId) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match crate::secret_file::read(&self.path(group), MAX_SECRET_LEN as u64) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Error::Store("owner_key_file_unreadable")),
        }
    }

    fn insert_new(&self, group: &GroupId, secret: &[u8]) -> Result<()> {
        match crate::secret_file::write_private_new(&self.path(group), secret) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::Exists),
            Err(_) => Err(Error::Store("owner_key_file_write_failed")),
        }
    }
}
