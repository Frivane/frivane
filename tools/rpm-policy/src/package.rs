//! Подписанные bytes связывают NEVRA, digest payload и таблицу файлов.
use crate::{
    rpm_header::{Envelope, Header},
    sha256, signature, Error, Result,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub name: String,
    pub epoch: u32,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl Identity {
    pub fn from_header(header: &Header<'_>) -> Result<Self> {
        let id = Self {
            name: header.string(1000)?.into(),
            epoch: header.optional_integer(1003, 0)?,
            version: header.string(1001)?.into(),
            release: header.string(1002)?.into(),
            arch: header.string(1022)?.into(),
        };
        if [&id.name, &id.version, &id.release, &id.arch]
            .iter()
            .any(|v| {
                v.is_empty()
                    || v.len() > 256
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._+~-".contains(&b))
            })
        {
            return Err(Error::Format);
        }
        Ok(id)
    }

    pub fn query_row(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}",
            self.name, self.epoch, self.version, self.release, self.arch
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRecord {
    pub path: String,
    pub sha256: String,
    pub mode: u32,
    pub flags: u32,
    pub user: String,
    pub group: String,
    pub link: String,
}

pub fn canonical_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() < 4096
        && path
            .split('/')
            .skip(1)
            .all(|p| !p.is_empty() && !matches!(p, "." | ".."))
        && !path.bytes().any(|b| b < 32 || b == 127)
}

pub fn file_table(header: &Header<'_>) -> Result<Vec<FileRecord>> {
    if header.optional_integer(5011, 0)? != 8 {
        return Err(Error::Digest);
    }
    let dirs = header.strings(1118)?;
    let names = header.strings(1117)?;
    let indexes = header.integers(1116, 4)?;
    let hashes = header.strings(1035)?;
    let modes = header.integers(1030, 2)?;
    let flags = header.integers(1037, 4)?;
    let sizes = header.integers(1028, 4)?;
    let users = header.strings(1039)?;
    let groups = header.strings(1040)?;
    let links = header.strings(1036)?;
    let n = names.len();
    if [
        indexes.len(),
        hashes.len(),
        modes.len(),
        flags.len(),
        sizes.len(),
        users.len(),
        groups.len(),
        links.len(),
    ]
    .iter()
    .any(|count| *count != n)
    {
        return Err(Error::Format);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    for i in 0..n {
        let path = format!(
            "{}{}",
            dirs.get(indexes[i] as usize).ok_or(Error::Format)?,
            names[i]
        );
        if !canonical_path(&path) || names[i].contains('/') || !seen.insert(path.clone()) {
            return Err(Error::Format);
        }
        let hash = if hashes[i].is_empty() && sizes[i] == 0 && flags[i] & 64 == 0 {
            sha256(b"")
        } else {
            hashes[i].to_ascii_lowercase()
        };
        if modes[i] & 0o170000 == 0o100000
            && flags[i] & 64 == 0
            && (hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Error::Digest);
        }
        files.push(FileRecord {
            path,
            sha256: hash,
            mode: modes[i],
            flags: flags[i],
            user: users[i].into(),
            group: groups[i].into(),
            link: links[i].into(),
        });
    }
    Ok(files)
}

#[derive(Debug)]
pub struct VerifiedPackage {
    identity: Identity,
    files: Vec<FileRecord>,
    artifact_sha256: String,
    signer: String,
}

impl VerifiedPackage {
    pub fn verify(
        bytes: &[u8],
        expected_sha256: &str,
        expected: &Identity,
        keyring: &[u8],
        anchor: &signature::TrustAnchor,
    ) -> Result<Self> {
        if expected_sha256.len() != 64 || sha256(bytes) != expected_sha256 {
            return Err(Error::Digest);
        }
        let rpm = Envelope::parse(bytes)?;
        let signer = signature::verify(
            rpm.signature.binary(268)?,
            rpm.header.raw(),
            keyring,
            anchor,
        )?;
        if !signer.binary_signature() {
            return Err(Error::Signature);
        }
        if rpm.header.optional_integer(5093, 0)? != 8
            || sha256(rpm.payload) != rpm.header.string(5092)?
        {
            return Err(Error::Digest);
        }
        let identity = Identity::from_header(&rpm.header)?;
        if &identity != expected {
            return Err(Error::Ownership);
        }
        Ok(Self {
            identity,
            files: file_table(&rpm.header)?,
            artifact_sha256: expected_sha256.into(),
            signer: signer.primary().into(),
        })
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn files(&self) -> &[FileRecord] {
        &self.files
    }
    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }
    pub fn signer(&self) -> &str {
        &self.signer
    }
}
