//! Ключ владельца: пара Ed25519 + ML-DSA-65 и идентификатор группы.
use super::{Error, Result};
use crate::mldsa65::{self, Domain, Mldsa65KeyPair, SignaturePair};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

const GROUP_DOMAIN: &[u8] = b"AEGIS-OWNER-GROUP-V1\0";
pub const ED25519_PUBLIC_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Закрытая часть живёт только в памяти этого процесса. Debug ничего не печатает.
pub struct OwnerKey {
    ed25519: Ed25519KeyPair,
    /// PKCS#8 v2 той же пары: единственное сохраняемое представление Ed25519.
    ed25519_pkcs8: Zeroizing<Vec<u8>>,
    mldsa65: Mldsa65KeyPair,
}

/// Открытая часть ключа владельца. Её можно показывать и раздавать.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerPublic {
    pub ed25519: [u8; ED25519_PUBLIC_LEN],
    pub mldsa65: Box<[u8; mldsa65::PUBLIC_KEY_LEN]>,
}

/// SHA-256 обеих открытых половин под отдельным доменом, строчный hex.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupId(String);

/// Обе подписи над одними байтами. Одной половины недостаточно.
#[derive(Clone)]
pub struct OwnerSignature {
    pub ed25519: [u8; ED25519_SIGNATURE_LEN],
    pub mldsa65: Box<[u8; mldsa65::SIGNATURE_LEN]>,
}

impl OwnerKey {
    pub fn generate() -> Result<Self> {
        let ed25519 = Ed25519KeyPair::generate().map_err(|_| Error::Crypto)?;
        let mldsa65 = Mldsa65KeyPair::generate().map_err(|_| Error::Crypto)?;
        Self::with_pair(ed25519, mldsa65)
    }

    /// Ed25519 в PKCS#8 v1 или v2 и сырые 4032 байта ML-DSA-65: так их хранит
    /// каталог владельца флота (`fleet-signing.pk8`, `fleet-mldsa65.key`).
    pub fn from_parts(ed25519_pkcs8: &[u8], mldsa65_private: &[u8]) -> Result<Self> {
        let ed25519 = Ed25519KeyPair::from_pkcs8(ed25519_pkcs8).map_err(|_| Error::Format)?;
        let mldsa65 =
            Mldsa65KeyPair::from_private_key(mldsa65_private).map_err(|_| Error::Format)?;
        Self::with_pair(ed25519, mldsa65)
    }

    fn with_pair(ed25519: Ed25519KeyPair, mldsa65: Mldsa65KeyPair) -> Result<Self> {
        let document = ed25519.to_pkcs8().map_err(|_| Error::Crypto)?;
        let ed25519_pkcs8 = Zeroizing::new(document.as_ref().to_vec());
        Ok(Self {
            ed25519,
            ed25519_pkcs8,
            mldsa65,
        })
    }

    pub fn public(&self) -> Result<OwnerPublic> {
        let ed25519 = self
            .ed25519
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::Crypto)?;
        let mldsa65 = self.mldsa65.public_key().map_err(|_| Error::Crypto)?;
        Ok(OwnerPublic {
            ed25519,
            mldsa65: Box::new(mldsa65),
        })
    }

    pub fn group_id(&self) -> Result<GroupId> {
        Ok(self.public()?.group_id())
    }

    /// Ed25519 подписывает `ed25519_domain || message`, ML-DSA-65 —
    /// `mldsa65_domain || message`, как ждёт `mldsa65::SignaturePair::verify`.
    /// Перед возвратом пара проверяется своим же открытым ключом.
    pub fn sign(
        &self,
        ed25519_domain: Domain<'_>,
        mldsa65_domain: Domain<'_>,
        message: &[u8],
    ) -> Result<OwnerSignature> {
        let transcript = [ed25519_domain.as_bytes(), message].concat();
        let ed25519 = self
            .ed25519
            .try_sign(&transcript)
            .map_err(|_| Error::Crypto)?
            .as_ref()
            .try_into()
            .map_err(|_| Error::Crypto)?;
        let mldsa65 = self
            .mldsa65
            .sign(mldsa65_domain, message)
            .map_err(|_| Error::Crypto)?;
        let signature = OwnerSignature {
            ed25519,
            mldsa65: Box::new(mldsa65),
        };
        signature.verify(&self.public()?, ed25519_domain, mldsa65_domain, message)?;
        Ok(signature)
    }

    pub(super) fn ed25519_pkcs8(&self) -> &[u8] {
        &self.ed25519_pkcs8
    }

    pub(super) fn mldsa65_private(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.mldsa65.private_key().map_err(|_| Error::Crypto)
    }
}

impl fmt::Debug for OwnerKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OwnerKey([redacted])")
    }
}

impl OwnerPublic {
    pub fn group_id(&self) -> GroupId {
        let mut hash = Sha256::new();
        hash.update(GROUP_DOMAIN);
        hash.update(self.ed25519);
        hash.update(self.mldsa65.as_slice());
        GroupId(hex::encode(hash.finalize()))
    }
}

impl fmt::Debug for OwnerPublic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "OwnerPublic({})", self.group_id().as_str())
    }
}

impl GroupId {
    /// Только 64 строчных hex-символа, не все нули.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() != 64
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || text.bytes().all(|b| b == b'0')
        {
            return Err(Error::Format);
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl OwnerSignature {
    pub fn verify(
        &self,
        public: &OwnerPublic,
        ed25519_domain: Domain<'_>,
        mldsa65_domain: Domain<'_>,
        message: &[u8],
    ) -> Result<()> {
        SignaturePair::new(Some(&self.ed25519), Some(self.mldsa65.as_slice()))
            .and_then(|pair| {
                pair.verify(
                    &public.ed25519,
                    public.mldsa65.as_slice(),
                    ed25519_domain,
                    mldsa65_domain,
                    message,
                )
            })
            .map_err(|_| Error::Crypto)
    }
}
