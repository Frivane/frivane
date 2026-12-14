//! Сервер привязан к первой записи владельца, с которой он стартовал.
//!
//! Запись владельца (`owner.json`) кладёт только установщик по закреплённому
//! SSH. Отпечаток первой записи хранится в `state_dir/owner.sha256`; с другой
//! записью сервер не стартует, пока каталог состояния не стёрт (то есть до
//! переустановки). Так подмена файла не переводит сервер к другому владельцу
//! с сохранённым состоянием.
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

const PIN_FILE: &str = "owner.sha256";

pub(super) fn check(state_dir: &Path, record: &[u8]) -> io::Result<()> {
    let digest = hex::encode(Sha256::digest(record));
    let path = state_dir.join(PIN_FILE);
    match std::fs::read_to_string(&path) {
        Ok(pinned) if pinned.trim() == digest => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owner record differs from the one this server was installed with",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            crate::secret_file::write_private_new(&path, digest.as_bytes())
        }
        Err(error) => Err(error),
    }
}
