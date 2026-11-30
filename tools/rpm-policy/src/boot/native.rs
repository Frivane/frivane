//! First standalone Alma boot-policy writer. It does not admit client full mode.
use super::{
    baseline::Baseline,
    bls::{self, Roots},
    curate,
    fault::Fault,
    fsops::Dir,
    host,
    journal::{Backup, Journal, Phase, Published, Role},
    marker, native_util,
};
use crate::{
    database::{self, DatabaseLease},
    sha256, Error, Result,
};
use serde_json::{json, Value};
use std::path::Path;

const DROP_IN:&str="hostonly=\"yes\"\nhostonly_cmdline=\"no\"\ndo_strip=\"no\"\ndo_hardlink=\"no\"\ncompress=\"cat\"\ndracutmodules=\"bash systemd systemd-initrd rootfs-block kernel-modules qemu udev-rules dracut-systemd fs-lib base shutdown\"\nomit_dracutmodules+=\" network network-manager network-legacy kernel-network-modules qemu-net nfs iscsi nbd cifs ssh-client \"\n";

struct Context {
    base: Baseline,
    lease: DatabaseLease,
    host: super::HostFacts,
    roots: Roots,
    exe: Vec<u8>,
}
impl Context {
    fn open(packages: &Path, keyring: &Path) -> Result<Self> {
        let exe = native_util::self_bytes()?;
        let base = Baseline::load(packages, keyring)?;
        let db = Path::new("/var/lib/rpm").canonicalize()?;
        let lease = DatabaseLease::acquire(&db, &db.join(".rpm.lock"))?;
        base.tools(&lease)?;
        let host = host::read(&lease)?;
        let roots = Roots::open()?;
        Ok(Self {
            base,
            lease,
            host,
            roots,
            exe,
        })
    }
    fn journal(&self) -> Result<Journal> {
        let j = Journal::load(&parent(false, &mut Fault::default())?)?;
        if j.record.helper.sha256 != sha256(&self.exe) {
            return Err(Error::Changed);
        }
        if j.record.phase != Phase::Removed && j.dir.absent("controller")? {
            return Err(Error::Changed);
        }
        Ok(j)
    }
}

fn parent(create: bool, fault: &mut Fault) -> Result<Dir> {
    let d = Dir::open(Path::new("/var/lib"))?;
    if d.absent("aegis-install")? && create {
        d.mkdir("aegis-install", fault)
    } else {
        d.child("aegis-install")
    }
}

fn status(j: &Journal, fault: &Fault) -> Value {
    json!({"schema":"aegis_alma_boot_policy_v1","phase":j.record.phase,"steps":fault.steps,"generation":j.record.generation,"nonce":j.record.nonce,"boot_policy_only":true,"full_mode_acceptance":false})
}

fn no_material(roots: &Roots) -> Result<()> {
    for d in [&roots.boot, &roots.entries, &roots.conf] {
        d.check()?;
        for p in std::fs::read_dir(d.path())? {
            let p = p?.file_name();
            let p = p.to_str().ok_or(Error::Format)?;
            if p.starts_with("aegis-alma-")
                || p.starts_with("99-aegis-alma-")
                || p.starts_with(".aegis-alma-")
            {
                return Err(Error::Ownership);
            }
        }
        d.check()?;
    }
    Ok(())
}

fn adopt_controller(j: &mut Journal, exe: &[u8], fault: &mut Fault) -> Result<()> {
    if j.record.phase != Phase::HostObserved || exe.is_empty() {
        return Err(Error::Boot);
    }
    if !j.dir.absent("controller")? {
        j.dir.matches("controller", &j.record.helper)?;
        if j.record.helper.sha256 != sha256(exe) {
            j.dir.remove("controller", &j.record.helper, fault)?;
        }
    }
    if j.dir.absent("controller")? {
        let file = j.dir.anonymous(exe, 0o700, fault)?;
        j.record.helper = file.stamp.clone();
        j.save(fault)?;
        j.dir.link("controller", &file, fault)?;
    }
    Ok(())
}

pub fn prepare(packages: &Path, keyring: &Path, stop: Option<u64>) -> Result<Value> {
    let c = Context::open(packages, keyring)?;
    let mut f = Fault::new(stop)?;
    let p = parent(true, &mut f)?;
    if p.absent(super::journal::STORE)? {
        no_material(&c.roots)?;
    }
    let mut j = Journal::create(&p, &c.host.boot_id, &c.exe, &mut f)?;
    if j.record.phase == Phase::Removed {
        absent_files(&j, &c.roots)?;
        if !j.dir.absent("controller")?
            || j.record
                .backups
                .iter()
                .any(|b| !j.dir.absent(&b.leaf).unwrap_or(false))
        {
            return Err(Error::Ownership);
        }
        j.record.phase = Phase::HostObserved;
        j.record.observed_boot = c.host.boot_id.clone();
        j.record.nonce = None;
        j.record.original = None;
        j.record.files.clear();
        j.record.backups.clear();
        j.record.candidate_boot = None;
        j.record.rollback_boot = None;
    }
    if j.record.phase == Phase::HostObserved {
        adopt_controller(&mut j, &c.exe, &mut f)?;
    }
    if j.record.helper.sha256 != sha256(&c.exe) {
        return Err(Error::Changed);
    }
    Ok(status(&j, &f))
}

pub fn inspect(packages: &Path, keyring: &Path, image: &Path) -> Result<Value> {
    let c = Context::open(packages, keyring)?;
    let raw = read_image(image)?;
    let nonce = native_util::nonce()?;
    let p = curate::build(&raw, &c.base, &c.lease, &c.host, &nonce, &c.exe)?;
    Ok(
        json!({"status":"candidate_verified","bytes":p.bytes().len(),"sha256":p.sha256(),"boot_policy_only":true,"full_mode_acceptance":false}),
    )
}

fn read_image(image: &Path) -> Result<Vec<u8>> {
    crate::command::protected_tool(image)?;
    database::stable_bytes(image, 128 << 20)
}

fn backup(j: &mut Journal, label: &str, data: &[u8], fault: &mut Fault) -> Result<()> {
    let mut keep = Vec::new();
    for b in &j.record.backups {
        if !j.dir.absent(&b.leaf)? {
            j.dir.matches(&b.leaf, &b.stamp)?;
            keep.push(b.clone());
        }
    }
    j.record.backups = keep;
    if let Some(b) = j.record.backups.iter().find(|b| b.leaf.ends_with(label)) {
        j.dir.matches(&b.leaf, &b.stamp)?;
        if b.stamp.sha256 != sha256(data) {
            return Err(Error::Changed);
        }
        return Ok(());
    }
    let nonce = j.record.nonce.as_ref().ok_or(Error::Boot)?;
    let leaf = format!("backup-{nonce}-{label}");
    let file = j.dir.anonymous(data, 0o600, fault)?;
    j.record.backups.push(Backup {
        leaf: leaf.clone(),
        stamp: file.stamp.clone(),
    });
    j.save(fault)?;
    j.dir.link(&leaf, &file, fault)
}

fn publish(
    j: &mut Journal,
    roots: &Roots,
    role: Role,
    data: &[u8],
    fault: &mut Fault,
) -> Result<()> {
    let nonce = j.record.nonce.as_ref().ok_or(Error::Boot)?.clone();
    let d = roots.role(role);
    let file = d.anonymous(data, 0o600, fault)?;
    j.record.files.push(Published {
        role,
        stamp: file.stamp.clone(),
    });
    j.save(fault)?;
    d.link(&role.target(&nonce), &file, fault)
}

pub fn apply(packages: &Path, keyring: &Path, image: &Path, stop: Option<u64>) -> Result<Value> {
    let c = Context::open(packages, keyring)?;
    let mut j = c.journal()?;
    let mut f = Fault::new(stop)?;
    // An interrupted Building or RollingBack publication resumes through rollback.
    if !matches!(j.record.phase, Phase::HostObserved | Phase::RolledBack) {
        return Err(Error::Boot);
    }
    if c.host.boot_id == j.record.observed_boot {
        return Err(Error::CloudRebootRequired);
    }
    if j.record.phase == Phase::RolledBack {
        absent_files(&j, &c.roots)?;
    }
    let (original, initrd, bls_bytes) = bls::original(&c.roots, &c.base, &c.lease, &c.host)?;
    let nonce = native_util::nonce()?;
    let raw = read_image(image)?;
    super::plan(
        &c.host,
        &initrd,
        c.base.package("dracut")?,
        c.base.package("dracut")?.artifact_sha256(),
    )?;
    let candidate = curate::build(&raw, &c.base, &c.lease, &c.host, &nonce, &c.exe)?;
    let entry = bls::candidate(&original, &bls_bytes, &nonce)?;
    j.record.phase = Phase::Building;
    j.record.nonce = Some(nonce.clone());
    j.record.original = Some(original.clone());
    j.record.files.clear();
    j.record.candidate_boot = None;
    j.record.rollback_boot = None;
    j.save(&mut f)?;
    backup(&mut j, "initrd", &initrd, &mut f)?;
    backup(&mut j, "bls", &bls_bytes, &mut f)?;
    publish(&mut j, &c.roots, Role::Image, candidate.bytes(), &mut f)?;
    publish(&mut j, &c.roots, Role::DropIn, DROP_IN.as_bytes(), &mut f)?;
    publish(&mut j, &c.roots, Role::Bls, &entry, &mut f)?;
    bls::check_original(&c.roots, &original, &c.base, &c.lease)?;
    bls::grubby(&original, &nonce)?;
    j.record.phase = Phase::Armed;
    j.save(&mut f)?;
    bls::select(&c.roots, &original, &nonce, true, &mut f)?;
    Ok(status(&j, &f))
}

fn backup_bytes(j: &Journal, label: &str) -> Result<Vec<u8>> {
    let b = j
        .record
        .backups
        .iter()
        .find(|b| b.leaf.ends_with(label))
        .ok_or(Error::Boot)?;
    j.dir.matches(&b.leaf, &b.stamp)?;
    Ok(j.dir.read(&b.leaf, 128 << 20)?.0)
}

fn validate(c: &Context, j: &Journal) -> Result<()> {
    let nonce = j.record.nonce.as_ref().ok_or(Error::Boot)?;
    let o = j.record.original.as_ref().ok_or(Error::Boot)?;
    if j.record.files.len() != 3 {
        return Err(Error::Boot);
    }
    bls::check_original(&c.roots, o, &c.base, &c.lease)?;
    for file in &j.record.files {
        let d = c.roots.role(file.role);
        d.matches(&file.role.target(nonce), &file.stamp)?;
        if !d.absent(&file.role.retired(nonce))? {
            return Err(Error::Changed);
        }
    }
    let image = c.roots.boot.read(&Role::Image.target(nonce), 128 << 20)?.0;
    let rebuilt = curate::build(&image, &c.base, &c.lease, &c.host, nonce, &c.exe)?;
    if rebuilt.bytes() != image {
        return Err(Error::Boot);
    }
    if c.roots.conf.read(&Role::DropIn.target(nonce), 16384)?.0 != DROP_IN.as_bytes() {
        return Err(Error::Changed);
    }
    if c.roots.entries.read(&Role::Bls.target(nonce), 16384)?.0
        != bls::candidate(o, &backup_bytes(j, "bls")?, nonce)?
    {
        return Err(Error::Changed);
    }
    if sha256(&backup_bytes(j, "initrd")?) != o.initrd.sha256 {
        return Err(Error::Changed);
    }
    bls::grubby(o, nonce)
}

pub fn verify(packages: &Path, keyring: &Path, boot: bool) -> Result<Value> {
    let c = Context::open(packages, keyring)?;
    let mut j = c.journal()?;
    let mut f = Fault::default();
    if !matches!(j.record.phase, Phase::Armed | Phase::BootVerified) {
        return Err(Error::Boot);
    }
    validate(&c, &j)?;
    if boot {
        let observation = marker::read()?;
        let nonce = j.record.nonce.as_ref().ok_or(Error::Boot)?;
        let o = j.record.original.as_ref().ok_or(Error::Boot)?;
        if c.host.boot_id == o.boot_id
            || observation.boot_id != c.host.boot_id
            || observation.nonce != *nonce
            || observation.kernel != o.kernel
            || observation.helper_sha256 != j.record.helper.sha256
            || c.host.kernel != o.kernel
        {
            return Err(Error::Boot);
        }
        if !c
            .host
            .cmdline
            .split_whitespace()
            .any(|s| s == format!("aegis.nonce={nonce}"))
            || bls::environment(&c.roots)?
                .get("next_entry")
                .is_some_and(|s| !s.is_empty())
        {
            return Err(Error::Boot);
        }
        j.record.phase = Phase::BootVerified;
        j.record.candidate_boot = Some(c.host.boot_id);
        j.save(&mut f)?;
    }
    Ok(status(&j, &f))
}

fn owned_or_absent(j: &Journal, roots: &Roots) -> Result<()> {
    let nonce = j.record.nonce.as_ref().ok_or(Error::Boot)?;
    for file in &j.record.files {
        let d = roots.role(file.role);
        let a = file.role.target(nonce);
        let b = file.role.retired(nonce);
        let absent_a = d.absent(&a)?;
        let absent_b = d.absent(&b)?;
        if !absent_a && !absent_b {
            return Err(Error::Changed);
        }
        if !absent_a {
            d.matches(&a, &file.stamp)?;
        }
        if !absent_b {
            d.matches(&b, &file.stamp)?;
        }
    }
    Ok(())
}

fn absent_files(j: &Journal, roots: &Roots) -> Result<()> {
    if let Some(nonce) = &j.record.nonce {
        for file in &j.record.files {
            let d = roots.role(file.role);
            if !d.absent(&file.role.target(nonce))? || !d.absent(&file.role.retired(nonce))? {
                return Err(Error::Changed);
            }
        }
    }
    Ok(())
}

fn retire(j: &Journal, roots: &Roots, role: Role, fault: &mut Fault) -> Result<()> {
    let Some(file) = j.record.files.iter().find(|f| f.role == role) else {
        return Ok(());
    };
    let nonce = j.record.nonce.as_ref().ok_or(Error::Boot)?;
    let d = roots.role(role);
    let public = role.target(nonce);
    let retired = role.retired(nonce);
    if !d.absent(&public)? {
        d.rename_to(&public, d, &retired, &file.stamp, fault)?;
    }
    if !d.absent(&retired)? {
        d.remove(&retired, &file.stamp, fault)?;
    }
    Ok(())
}

pub fn rollback(packages: &Path, keyring: &Path, stop: Option<u64>) -> Result<Value> {
    let c = Context::open(packages, keyring)?;
    let mut j = c.journal()?;
    let mut f = Fault::new(stop)?;
    if matches!(j.record.phase, Phase::RolledBack | Phase::Removed) {
        absent_files(&j, &c.roots)?;
        bls::check_original(
            &c.roots,
            j.record.original.as_ref().ok_or(Error::Boot)?,
            &c.base,
            &c.lease,
        )?;
        if bls::environment(&c.roots)?
            .get("next_entry")
            .is_some_and(|s| !s.is_empty())
        {
            return Err(Error::Changed);
        }
        return Ok(status(&j, &f));
    }
    if j.record.phase == Phase::HostObserved {
        return Err(Error::Boot);
    }
    let o = j.record.original.as_ref().ok_or(Error::Boot)?.clone();
    let nonce = j.record.nonce.as_ref().ok_or(Error::Boot)?.clone();
    bls::check_original(&c.roots, &o, &c.base, &c.lease)?;
    owned_or_absent(&j, &c.roots)?;
    let env = bls::environment(&c.roots)?;
    if env
        .get("next_entry")
        .is_some_and(|s| !s.is_empty() && s != &format!("aegis-alma-{nonce}"))
    {
        return Err(Error::Changed);
    }
    j.record.phase = Phase::RollingBack;
    j.save(&mut f)?;
    bls::select(&c.roots, &o, &nonce, false, &mut f)?;
    for role in [Role::Bls, Role::Image, Role::DropIn] {
        retire(&j, &c.roots, role, &mut f)?;
    }
    bls::check_original(&c.roots, &o, &c.base, &c.lease)?;
    absent_files(&j, &c.roots)?;
    j.record.phase = Phase::RolledBack;
    j.record.rollback_boot = Some(c.host.boot_id);
    j.save(&mut f)?;
    Ok(status(&j, &f))
}

pub fn uninstall(packages: &Path, keyring: &Path, stop: Option<u64>) -> Result<Value> {
    let c = Context::open(packages, keyring)?;
    let mut j = c.journal()?;
    let mut f = Fault::new(stop)?;
    if !matches!(j.record.phase, Phase::RolledBack | Phase::Removed) {
        return Err(Error::Boot);
    }
    absent_files(&j, &c.roots)?;
    if c.host
        .cmdline
        .split_whitespace()
        .any(|s| s.starts_with("aegis.nonce="))
        || j.record.rollback_boot.as_ref() == Some(&c.host.boot_id)
    {
        return Err(Error::OrdinaryBootRequired);
    }
    bls::check_original(
        &c.roots,
        j.record.original.as_ref().ok_or(Error::Boot)?,
        &c.base,
        &c.lease,
    )?;
    for b in &j.record.backups {
        if !j.dir.absent(&b.leaf)? {
            j.dir.matches(&b.leaf, &b.stamp)?;
        }
    }
    if !j.dir.absent("controller")? {
        j.dir.matches("controller", &j.record.helper)?;
    }
    j.record.phase = Phase::Removed;
    j.save(&mut f)?;
    for b in &j.record.backups {
        if !j.dir.absent(&b.leaf)? {
            j.dir.remove(&b.leaf, &b.stamp, &mut f)?;
        }
    }
    if !j.dir.absent("controller")? {
        j.dir.remove("controller", &j.record.helper, &mut f)?;
    }
    Ok(status(&j, &f))
}

pub fn early_marker() -> Result<()> {
    marker::run()
}

#[cfg(test)]
#[path = "native_tests.rs"]
mod tests;
