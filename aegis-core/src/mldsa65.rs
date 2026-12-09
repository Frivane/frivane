//! Низкоуровневый ML-DSA-65 и обязательная пара Ed25519 + ML-DSA-65.
//!
//! Форматы объектов и TLS сюда не входят. Подписывается `domain || message`
//! (pure ML-DSA с пустым контекстом FIPS 204, без предварительного хеша).
//! Для каждого объекта вызывающая сторона выбирает новый домен, а для пары
//! передаёт одинаковые канонические факты под доменами двух алгоритмов.

use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_65, ML_DSA_65_SIGNING,
};
use zeroize::Zeroizing;

/// Длина сырого открытого ключа ML-DSA-65, не SPKI/DER.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Длина подписи ML-DSA-65.
pub const SIGNATURE_LEN: usize = 3309;
/// Длина развёрнутого сырого закрытого ключа ML-DSA-65, не 32-байтного seed/PKCS#8.
pub const PRIVATE_KEY_LEN: usize = 4032;

const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;

/// Ошибки не содержат ключевого материала или подписанных данных.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid exact key or signature length")]
    InvalidLength,
    #[error("domain must be nonempty and end in exactly one NUL")]
    InvalidDomain,
    #[error("both signatures are required")]
    MissingSignature,
    #[error("cryptographic operation failed")]
    Crypto,
}

/// Непустой домен с завершающим NUL и без NUL внутри.
///
/// Завершающий разделитель исключает неоднозначность границы домена и сообщения.
/// Назначение и уникальность домена задаются будущей схемой объекта.
#[derive(Debug, Clone, Copy)]
pub struct Domain<'a>(&'a [u8]);

impl<'a> Domain<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < 2 || bytes.last() != Some(&0) || bytes[..bytes.len() - 1].contains(&0) {
            return Err(Error::InvalidDomain);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    fn message(self, message: &[u8]) -> Vec<u8> {
        [self.0, message].concat()
    }
}

/// Ключ только ML-DSA-65. Независимая генерация использует RNG aws-lc-rs.
///
/// Импорт принимает только развёрнутые сырые 4032 байта. Seed и DER намеренно
/// не принимаются: они не являются этим представлением закрытого ключа.
/// Опека файла ключа остаётся задачей вызывающей стороны.
pub struct Mldsa65KeyPair(PqdsaKeyPair);

impl Mldsa65KeyPair {
    pub fn generate() -> Result<Self, Error> {
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map(Self)
            .map_err(|_| Error::Crypto)
    }

    pub fn from_private_key(bytes: &[u8]) -> Result<Self, Error> {
        exact_length(bytes, PRIVATE_KEY_LEN)?;
        PqdsaKeyPair::from_raw_private_key(&ML_DSA_65_SIGNING, bytes)
            .map(Self)
            .map_err(|_| Error::Crypto)
    }

    pub fn public_key(&self) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
        self.0
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::InvalidLength)
    }

    /// Возвращаемый буфер и временный буфер aws-lc-rs обнуляются при освобождении.
    /// Вызывающая сторона обязана защитить любые сделанные ею копии.
    pub fn private_key(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let raw = self
            .0
            .private_key()
            .as_raw_bytes()
            .map_err(|_| Error::Crypto)?;
        exact_length(raw.as_ref(), PRIVATE_KEY_LEN)?;
        Ok(Zeroizing::new(raw.as_ref().to_vec()))
    }

    pub fn sign(&self, domain: Domain<'_>, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
        let mut signature = [0; SIGNATURE_LEN];
        let length = self
            .0
            .sign(&domain.message(message), &mut signature)
            .map_err(|_| Error::Crypto)?;
        if length != SIGNATURE_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(signature)
    }
}

/// Проверяет сырые ключ и подпись только ML-DSA-65 с точными длинами.
/// Любые 44/87, DER-обёртки, усечения и дополнения отвергаются до криптографии.
pub fn verify(
    public_key: &[u8],
    domain: Domain<'_>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    exact_length(public_key, PUBLIC_KEY_LEN)?;
    exact_length(signature, SIGNATURE_LEN)?;
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(&domain.message(message), signature)
        .map_err(|_| Error::Crypto)
}

/// Две обязательные подписи. Тип не задаёт сериализацию и не выбирает схему.
/// Проверка требует оба закреплённых ключа; их доверие обеспечивает вызывающий.
#[derive(Clone, Copy)]
pub struct SignaturePair<'a> {
    ed25519: &'a [u8],
    mldsa65: &'a [u8],
}

impl<'a> SignaturePair<'a> {
    /// Отсутствие любой половины — отказ, без перехода к одной подписи.
    pub fn new(ed25519: Option<&'a [u8]>, mldsa65: Option<&'a [u8]>) -> Result<Self, Error> {
        let ed25519 = ed25519.ok_or(Error::MissingSignature)?;
        let mldsa65 = mldsa65.ok_or(Error::MissingSignature)?;
        exact_length(ed25519, ED25519_SIGNATURE_LEN)?;
        exact_length(mldsa65, SIGNATURE_LEN)?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// Успех возможен только для обеих подписей над одними каноническими фактами.
    /// Два домена позволяют сохранить классический домен при вводе нового PQ.
    pub fn verify(
        &self,
        ed25519_public_key: &[u8],
        mldsa65_public_key: &[u8],
        ed25519_domain: Domain<'_>,
        mldsa65_domain: Domain<'_>,
        message: &[u8],
    ) -> Result<(), Error> {
        exact_length(ed25519_public_key, ED25519_PUBLIC_KEY_LEN)?;
        exact_length(mldsa65_public_key, PUBLIC_KEY_LEN)?;
        UnparsedPublicKey::new(&ED25519, ed25519_public_key)
            .verify(&ed25519_domain.message(message), self.ed25519)
            .map_err(|_| Error::Crypto)?;
        verify(mldsa65_public_key, mldsa65_domain, message, self.mldsa65)
    }
}

fn exact_length(bytes: &[u8], expected: usize) -> Result<(), Error> {
    if bytes.len() != expected {
        return Err(Error::InvalidLength);
    }
    Ok(())
}
