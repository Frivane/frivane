//! Install-local RFC 1929 credentials, independent of enrollment/device material.
use rand::RngCore;
use serde::{Deserialize, Deserializer};
use std::{fmt, io, path::Path};
use zeroize::Zeroizing;

pub const MAX_RECORD_BYTES: u64 = 1024;

#[derive(Clone)]
pub struct LocalSocksAuth {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl fmt::Debug for LocalSocksAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalSocksAuth([redacted])")
    }
}

fn rejected(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "local SOCKS credential rejected")
}

fn private_text<'de, D: Deserializer<'de>>(de: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(de).map(Zeroizing::new)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    #[serde(deserialize_with = "private_text")]
    username: Zeroizing<String>,
    #[serde(deserialize_with = "private_text")]
    password: Zeroizing<String>,
}

impl LocalSocksAuth {
    /// Installation/update boundary only. Preserve an existing private record;
    /// otherwise publish 32 bytes of independent OS entropy, owner-only from
    /// the first byte. Invalid or inaccessible existing records never rotate.
    pub fn provision(path: &Path) -> io::Result<Self> {
        match Self::load(path) {
            Ok(auth) => return Ok(auth),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut entropy = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(entropy.as_mut())
            .map_err(|_| rejected(io::ErrorKind::Other))?;
        let password = Zeroizing::new(hex::encode(entropy.as_ref()));
        #[derive(serde::Serialize)]
        struct Output<'a> {
            version: u8,
            username: &'a str,
            password: &'a str,
        }
        let bytes = Zeroizing::new(serde_json::to_vec(&Output {
            version: 1,
            username: "aegis",
            password: &password,
        })?);
        match crate::secret_file::write_private_new(path, &bytes) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(rejected(error.kind())),
        }
        Self::load(path)
    }

    /// Require an existing absolute, bounded, descriptor-checked private file.
    /// Unix uses the existing owner/root and no-follow secret policy; Windows
    /// uses its existing owner/SYSTEM/Administrators descriptor ACL policy.
    pub fn load(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(rejected(io::ErrorKind::InvalidInput));
        }
        crate::secret_file::trusted_read_parent(path).map_err(|error| rejected(error.kind()))?;
        let raw = crate::secret_file::read(path, MAX_RECORD_BYTES)
            .map_err(|error| rejected(error.kind()))?;
        Self::from_bytes(&raw)
    }

    fn from_bytes(raw: &[u8]) -> io::Result<Self> {
        if raw.len() as u64 > MAX_RECORD_BYTES {
            return Err(rejected(io::ErrorKind::InvalidData));
        }
        let record: Record =
            serde_json::from_slice(raw).map_err(|_| rejected(io::ErrorKind::InvalidData))?;
        if record.version != 1
            || !(1..=255).contains(&record.username.len())
            || !(1..=255).contains(&record.password.len())
        {
            return Err(rejected(io::ErrorKind::InvalidData));
        }
        Ok(Self {
            username: record.username,
            password: record.password,
        })
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

#[cfg(test)]
#[path = "local_socks_auth_tests.rs"]
mod tests;
