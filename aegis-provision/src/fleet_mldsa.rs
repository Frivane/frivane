//! Самостоятельная файловая опека второго ключа владельца.
use crate::fleet::Refused;
use aegis_core::{
    mldsa65::{self, Mldsa65KeyPair},
    secret_file,
};
use std::{io, path::Path};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Refused>;
pub const KEY: &str = "fleet-mldsa65.key";
pub const PUBLIC: &str = "fleet-mldsa65.pub";

pub fn load(directory: &Path) -> Result<Mldsa65KeyPair> {
    let private = read(&directory.join(KEY), mldsa65::PRIVATE_KEY_LEN).map_err(|_| Refused)?;
    let key = Mldsa65KeyPair::from_private_key(&private).map_err(|_| Refused)?;
    if public(directory)? != key.public_key().map_err(|_| Refused)? {
        return Err(Refused);
    }
    Ok(key)
}

pub fn initialize(directory: &Path) -> Result<Mldsa65KeyPair> {
    match read(&directory.join(KEY), mldsa65::PRIVATE_KEY_LEN) {
        Ok(_) => return load(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Refused),
    }
    // Не заменяем ключ при потере одной половины локального хранилища.
    if std::fs::symlink_metadata(directory.join(PUBLIC)).is_ok() {
        return Err(Refused);
    }
    let key = Mldsa65KeyPair::generate().map_err(|_| Refused)?;
    let private = key.private_key().map_err(|_| Refused)?;
    secret_file::write_private_new(&directory.join(KEY), &private).map_err(|_| Refused)?;
    secret_file::write_private_new(
        &directory.join(PUBLIC),
        hex::encode(key.public_key().map_err(|_| Refused)?).as_bytes(),
    )
    .map_err(|_| Refused)?;
    Ok(key)
}

pub fn public(directory: &Path) -> Result<[u8; mldsa65::PUBLIC_KEY_LEN]> {
    let bytes = read(&directory.join(PUBLIC), 2 * mldsa65::PUBLIC_KEY_LEN).map_err(|_| Refused)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Refused)?;
    let public = hex::decode(text).map_err(|_| Refused)?;
    if hex::encode(&public) != text {
        return Err(Refused);
    }
    public.try_into().map_err(|_| Refused)
}

/// Проверки относятся к открытому дескриптору, а не к имени до open.
/// Ни приватный ключ, ни его закрепление не могут быть алиасом другого файла.
fn read(path: &Path, length: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    secret_file::trusted_parent(path)?;
    let bytes = secret_file::read_single_link(path, length as u64)?;
    if bytes.len() != length {
        return Err(io::Error::other("fleet key size rejected"));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "fleet_key_tests.rs"]
mod tests;
