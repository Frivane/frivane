//! Exact laboratory snapshot of signed Alma packages, not a general RPM trust policy.
use crate::{
    database::{self, DatabaseLease},
    package::{FileRecord, Identity, VerifiedPackage},
    sha256,
    signature::TrustAnchor,
    Error, Result,
};
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    identity: Identity,
    sha256: String,
}

pub(crate) struct Baseline {
    packages: Vec<VerifiedPackage>,
    files: BTreeMap<String, (usize, FileRecord)>,
}

pub(crate) fn canonical(path: &str) -> String {
    for (old, new) in [
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
    ] {
        if let Some(s) = path.strip_prefix(old) {
            return format!("{new}{s}");
        }
    }
    path.into()
}

impl Baseline {
    pub fn load(directory: &Path, keyring: &Path) -> Result<Self> {
        crate::command::protected_tool(keyring)?;
        super::fsops::Dir::open(directory)?;
        let keys = database::stable_bytes(keyring, 4 << 20)?;
        let metas: Vec<Meta> = serde_json::from_str(include_str!(
            "../../tests/fixtures/alma98/boot-packages.json"
        ))
        .map_err(|_| Error::Format)?;
        if metas.len() != 66 {
            return Err(Error::Format);
        }
        let mut packages = Vec::new();
        let mut files: BTreeMap<String, (usize, FileRecord)> = BTreeMap::new();
        for m in metas {
            let i = &m.identity;
            let path = directory.join(format!(
                "{}-{}-{}.{}.rpm",
                i.name, i.version, i.release, i.arch
            ));
            let bytes = database::stable_bytes(&path, 128 << 20)?;
            let package = VerifiedPackage::verify(
                &bytes,
                &m.sha256,
                i,
                &keys,
                &TrustAnchor::alma98_snapshot(),
            )?;
            for file in package.files() {
                let name = canonical(&file.path);
                if let Some((_, old)) = files.get(&name) {
                    if (
                        old.mode,
                        &old.sha256,
                        &old.link,
                        old.flags,
                        &old.user,
                        &old.group,
                    ) != (
                        file.mode,
                        &file.sha256,
                        &file.link,
                        file.flags,
                        &file.user,
                        &file.group,
                    ) {
                        return Err(Error::Ownership);
                    }
                } else {
                    files.insert(name, (packages.len(), file.clone()));
                }
            }
            packages.push(package);
        }
        Ok(Self { packages, files })
    }

    pub fn package(&self, name: &str) -> Result<&VerifiedPackage> {
        let p: Vec<_> = self
            .packages
            .iter()
            .filter(|p| p.identity().name == name)
            .collect();
        if p.len() != 1 {
            return Err(Error::Ownership);
        }
        Ok(p[0])
    }

    pub fn file(&self, path: &str) -> Result<&FileRecord> {
        self.files
            .get(&canonical(path))
            .map(|(_, f)| f)
            .ok_or(Error::Ownership)
    }

    pub fn installed(&self, lease: &DatabaseLease, path: &str) -> Result<()> {
        let (i, f) = self.files.get(&canonical(path)).ok_or(Error::Ownership)?;
        lease
            .verify_installed(&self.packages[*i], &[&f.path])?
            .check_lease()
    }

    pub fn source(&self, lease: &DatabaseLease, path: &str) -> Result<Vec<u8>> {
        self.installed(lease, path)?;
        let f = self.file(path)?;
        let b = database::stable_bytes(Path::new(&f.path), 128 << 20)?;
        if sha256(&b) != f.sha256 {
            return Err(Error::Changed);
        }
        Ok(b)
    }

    pub fn tools(&self, lease: &DatabaseLease) -> Result<()> {
        let dracut = self.package("dracut")?;
        let paths: Vec<_> = dracut
            .files()
            .iter()
            .filter(|f| f.mode & 0o170000 == 0o100000 && f.flags & 64 == 0)
            .map(|f| f.path.as_str())
            .collect();
        lease.verify_installed(dracut, &paths)?.check_lease()?;
        for path in [
            "/usr/bin/kmod",
            "/usr/bin/grub2-editenv",
            "/usr/sbin/grubby",
            "/usr/libexec/grubby/grubby-bls",
            "/usr/libexec/grubby/rpm-sort",
            "/usr/bin/bash",
            "/usr/lib/systemd/systemd",
            "/usr/lib/os-release",
        ] {
            self.installed(lease, path)?;
        }
        Ok(())
    }

    pub fn kernel(&self, lease: &DatabaseLease, kernel: &str, bytes: &[u8]) -> Result<()> {
        let p = self.package("kernel-core")?;
        let i = p.identity();
        if format!("{}-{}.{}", i.version, i.release, i.arch) != kernel {
            return Err(Error::Boot);
        }
        lease.identity_matches(i)?;
        let f = self.file(&format!("/usr/lib/modules/{kernel}/vmlinuz"))?;
        if f.flags & 64 != 0
            || f.mode & 0o170000 != 0o100000
            || f.user != "root"
            || f.group != "root"
            || f.sha256 != sha256(bytes)
        {
            return Err(Error::Digest);
        }
        Ok(())
    }
}
