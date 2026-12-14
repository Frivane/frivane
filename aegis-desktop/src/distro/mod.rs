//! Fixed distribution plans; enrollment remains in the shared privileged core.
pub mod almalinux98;
pub mod debian13;
pub mod package;
pub mod progress;
pub mod ubuntu2404;
pub mod ubuntu2604;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageKind {
    Deb,
    Rpm,
}

#[derive(Debug)]
pub struct Step {
    pub id: &'static str,
    pub title_en: &'static str,
    pub title_ru: &'static str,
    pub argv: Vec<String>,
    pub timeout_s: u64,
    pub needs_reboot_after: bool,
}

pub trait Distro {
    fn id(&self) -> &'static str;
    fn matches(&self, os_release: &str) -> bool;
    fn package_kind(&self) -> PackageKind;
    fn client_package_file(&self, arch: &str) -> String;
    fn prepare_steps(&self, rel: &str) -> Vec<Step>;
    fn after_reboot_checks(&self, rel: &str) -> Vec<Step>;
    fn install_client(&self, rel: &str, pkg: &str) -> Vec<Step>;
    fn known_refusals(&self) -> &'static [(&'static str, &'static str)];
}

static DISTROS: [&(dyn Distro + Sync); 4] = [
    &ubuntu2404::Ubuntu2404,
    &ubuntu2604::Ubuntu2604,
    &debian13::Debian13,
    &almalinux98::AlmaLinux98,
];

pub fn select(os_release: &str) -> crate::Result<&'static dyn Distro> {
    let mut matches = DISTROS.iter().filter(|d| d.matches(os_release));
    let Some(distro) = matches.next().copied() else {
        if let Some(version) = almalinux98::unreviewed_later_release(os_release) {
            return Err(format!(
                "AlmaLinux {version}: full-device protection is reviewed for AlmaLinux 9.8 only. \
                 The client works in SOCKS mode; the desktop join waits for a reviewed {version} profile."
            )
            .into());
        }
        return Err("Supported systems: Ubuntu 24.04/26.04, Debian 13, AlmaLinux 9.8".into());
    };
    if matches.next().is_some() {
        return Err("ambiguous distribution identity".into());
    }
    Ok(distro)
}

pub fn current() -> crate::Result<&'static dyn Distro> {
    select(&std::fs::read_to_string("/etc/os-release")?)
}

pub fn plan(distro: &dyn Distro, rel: &str, arch: &str) -> crate::Result<Vec<Step>> {
    let name = distro.client_package_file(arch);
    if name.is_empty() {
        return Err("unsupported client package architecture".into());
    }
    let mut steps = distro.prepare_steps(rel);
    steps.extend(distro.after_reboot_checks(rel));
    steps.extend(distro.install_client(rel, &format!("{}/{name}", crate::CLIENT_PACKAGES)));
    if steps.is_empty() || steps.iter().any(|s| s.argv.is_empty() || s.timeout_s == 0) {
        return Err("invalid distribution plan".into());
    }
    Ok(steps)
}

pub fn plan_hash(steps: &[Step]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for step in steps {
        for value in std::iter::once(step.id).chain(step.argv.iter().map(String::as_str)) {
            hash.update((value.len() as u64).to_le_bytes());
            hash.update(value.as_bytes());
        }
        hash.update(step.timeout_s.to_le_bytes());
        hash.update([u8::from(step.needs_reboot_after)]);
    }
    format!("{:x}", hash.finalize())
}
