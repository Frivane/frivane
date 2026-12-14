//! Запасная копия ключа владельца под паролем.
//!
//! Файл: заголовок | шифртекст | SHA-256 всего предыдущего.
//! Заголовок: `MAGIC | версия | KDF | m KiB | t | p | соль 16 | nonce 24 |
//! длина шифртекста` (числа u32 BE). Ключ шифра даёт Argon2id из пароля,
//! шифр — XChaCha20-Poly1305, заголовок целиком — его дополнительные данные.
//! Контрольная сумма только отличает повреждённый файл от неверного пароля;
//! подлинность обеспечивает шифр.
use super::{secret::MAX_SECRET_LEN, Error, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fmt;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"AEGIS-OWNER-BACKUP\0";
const VERSION: u8 = 1;
const KDF_ARGON2ID_V13: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const CHECKSUM_LEN: usize = 32;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = MAGIC.len() + 2 + 3 * 4 + SALT_LEN + NONCE_LEN + 4;
const MIN_BACKUP_BYTES: usize = HEADER_LEN + TAG_LEN + CHECKSUM_LEN;
pub const MAX_BACKUP_BYTES: usize = HEADER_LEN + MAX_SECRET_LEN + TAG_LEN + CHECKSUM_LEN;
pub const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 1024;

/// Пароль копии. Debug его не печатает, память стирается при освобождении.
/// Пароль приводится к NFC до подсчёта длины и до Argon2: один и тот же
/// пароль, набранный на другой системе (например, в NFD), открывает копию.
pub struct BackupPassword(Zeroizing<String>);

impl BackupPassword {
    pub fn new(password: String) -> Result<Self> {
        let password = Zeroizing::new(password);
        if password.len() > MAX_PASSWORD_BYTES {
            return Err(Error::WeakPassword);
        }
        let normalized = nfc(&password);
        if normalized.chars().count() < MIN_PASSWORD_CHARS || normalized.len() > MAX_PASSWORD_BYTES
        {
            return Err(Error::WeakPassword);
        }
        Ok(Self(normalized))
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for BackupPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BackupPassword([redacted])")
    }
}

/// NFC без лишних копий в памяти: NFC удлиняет строку не больше чем втрое,
/// поэтому буфер заранее нужного размера не перевыделяется.
fn nfc(password: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3));
    for ch in password.nfc() {
        normalized.push(ch);
    }
    normalized
}

/// Параметры Argon2id. Новые копии всегда создаются с `DEFAULT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl KdfParams {
    /// 256 МиБ, t = 3, p = 1.
    pub const DEFAULT: Self = Self {
        memory_kib: 256 * 1024,
        iterations: 3,
        parallelism: 1,
    };
    /// Слабее копия не принимается: m < 64 МиБ или t < 2.
    pub const MIN_MEMORY_KIB: u32 = 64 * 1024;
    pub const MIN_ITERATIONS: u32 = 2;
    /// Верхние пределы защищают от файла, который просит гигабайты памяти.
    pub const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024;
    pub const MAX_ITERATIONS: u32 = 10;
    pub const MAX_PARALLELISM: u32 = 4;

    pub fn memory_kib(&self) -> u32 {
        self.memory_kib
    }
    pub fn iterations(&self) -> u32 {
        self.iterations
    }
    pub fn parallelism(&self) -> u32 {
        self.parallelism
    }

    fn check(self) -> Result<Self> {
        if !(Self::MIN_MEMORY_KIB..=Self::MAX_MEMORY_KIB).contains(&self.memory_kib)
            || !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&self.iterations)
            || !(1..=Self::MAX_PARALLELISM).contains(&self.parallelism)
        {
            return Err(Error::KdfParams);
        }
        Ok(self)
    }

    fn derive(self, password: &BackupPassword, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let params = argon2::Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|_| Error::KdfParams)?;
        let argon =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut key = Zeroizing::new([0; KEY_LEN]);
        argon
            .hash_password_into(password.as_bytes(), salt, key.as_mut())
            .map_err(|_| Error::Crypto)?;
        Ok(key)
    }
}

/// Новая копия всегда с параметрами по умолчанию.
pub(super) fn seal(secret: &[u8], password: &BackupPassword) -> Result<Vec<u8>> {
    seal_with(secret, password, KdfParams::DEFAULT)
}

/// Отдельный вход только для тестов с допустимым минимумом параметров.
pub(super) fn seal_with(
    secret: &[u8],
    password: &BackupPassword,
    params: KdfParams,
) -> Result<Vec<u8>> {
    let params = params.check()?;
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(Error::Format);
    }
    let mut salt = [0; SALT_LEN];
    let mut nonce = [0; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let length = u32::try_from(secret.len() + TAG_LEN).map_err(|_| Error::Format)?;
    let mut out = Vec::with_capacity(MAX_BACKUP_BYTES);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(KDF_ARGON2ID_V13);
    for value in [params.memory_kib, params.iterations, params.parallelism] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&length.to_be_bytes());
    let key = params.derive(password, &salt)?;
    let ciphertext = cipher(&key)
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: &out,
            },
        )
        .map_err(|_| Error::Crypto)?;
    out.extend_from_slice(&ciphertext);
    let checksum = Sha256::digest(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

/// Порядок отказов: не копия → `Format`, повреждение → `Damaged`, слабые или
/// чрезмерные параметры → `KdfParams` (до Argon2), иначе шифр → `WrongPassword`.
pub(super) fn open(bytes: &[u8], password: &BackupPassword) -> Result<Zeroizing<Vec<u8>>> {
    if !bytes.starts_with(MAGIC) {
        return Err(Error::Format);
    }
    if bytes.len() < MIN_BACKUP_BYTES || bytes.len() > MAX_BACKUP_BYTES {
        return Err(Error::Damaged);
    }
    let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
    if Sha256::digest(body).as_slice() != checksum {
        return Err(Error::Damaged);
    }
    let (header, ciphertext) = body.split_at(HEADER_LEN);
    let mut fields = Fields(&header[MAGIC.len()..]);
    if fields.byte()? != VERSION || fields.byte()? != KDF_ARGON2ID_V13 {
        return Err(Error::Format);
    }
    let params = KdfParams {
        memory_kib: fields.number()?,
        iterations: fields.number()?,
        parallelism: fields.number()?,
    };
    let salt = fields.take(SALT_LEN)?;
    let nonce = fields.take(NONCE_LEN)?;
    if usize::try_from(fields.number()?).ok() != Some(ciphertext.len())
        || ciphertext.len() <= TAG_LEN
    {
        return Err(Error::Damaged);
    }
    let key = params.check()?.derive(password, salt)?;
    cipher(&key)
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::WrongPassword)
}

fn cipher(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key))
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        if self.0.len() < length {
            return Err(Error::Damaged);
        }
        let (head, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn number(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes(
            bytes.try_into().map_err(|_| Error::Damaged)?,
        ))
    }
}

#[cfg(test)]
pub(super) mod testing {
    use super::*;

    /// Допустимый минимум: тесты быстрее, порог при этом не снижается.
    pub const FLOOR: KdfParams = KdfParams {
        memory_kib: KdfParams::MIN_MEMORY_KIB,
        iterations: KdfParams::MIN_ITERATIONS,
        parallelism: 1,
    };

    pub fn with(memory_kib: u32, iterations: u32, parallelism: u32) -> KdfParams {
        KdfParams {
            memory_kib,
            iterations,
            parallelism,
        }
    }

    /// Параметры KDF из заголовка, без расшифровки.
    pub fn params(bytes: &[u8]) -> KdfParams {
        let mut fields = Fields(&bytes[MAGIC.len() + 2..HEADER_LEN]);
        KdfParams {
            memory_kib: fields.number().unwrap(),
            iterations: fields.number().unwrap(),
            parallelism: fields.number().unwrap(),
        }
    }

    /// Пересчитать контрольную сумму после намеренной правки заголовка.
    pub fn reseal_checksum(bytes: &mut Vec<u8>) {
        bytes.truncate(bytes.len() - CHECKSUM_LEN);
        let checksum = Sha256::digest(&bytes[..]);
        bytes.extend_from_slice(&checksum);
    }

    pub const HEADER: usize = HEADER_LEN;
    pub const MAGIC_LEN: usize = MAGIC.len();
}
