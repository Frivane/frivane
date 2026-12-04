use super::{install, process, recovery, release, store::Store};
use crate::{
    model::{State, Step},
    Result, RELEASE,
};

pub fn run(store: &Store, state: &mut State) -> Result<()> {
    if state.step != Step::Removing {
        release::prepare()?;
        recovery::prepare()?;
        state.step = Step::Removing;
        store.save(state)?;
    }
    // Remove the dependent desktop package first, with normal dpkg checks.
    // A separately registered, byte-pinned recovery UI/helper survives this
    // step and reboot. A refused client purge can therefore be retried from
    // the menu without replacing the identity or weakening its own gates.
    let kind = crate::distro::current()?.package_kind();
    match kind {
        crate::distro::PackageKind::Deb => {
            process::run("/usr/bin/dpkg", &["--remove", "aegis-desktop"])?;
        }
        crate::distro::PackageKind::Rpm => {
            let query = process::output("/usr/bin/rpm", &["-q", "aegis-desktop"])?;
            if query.status.success() {
                process::run("/usr/bin/rpm", &["--erase", "aegis-desktop"])?;
            } else if query.status.code() != Some(1) {
                return Err("RPM database query failed".into());
            }
        }
    }
    let script = format!("{RELEASE}/scripts/aegis-ubuntu-uninstall.sh");
    let result = process::run("/bin/bash", &[&script, "purge"])?;
    if !result.lines().any(|row| row.contains("result=PASS")) {
        return Err(result.into());
    }
    let result = process::run("/bin/bash", &[&script, "verify"])?;
    if !result.contains("verify=PASS leftovers=0") {
        return Err(result.into());
    }
    store.directory.remove("invitation")?;
    if kind == crate::distro::PackageKind::Deb {
        process::run("/usr/bin/dpkg", &["--purge", "aegis-desktop"])?;
    }
    install::cleanup_log()?;
    recovery::cleanup()?;
    std::fs::remove_dir_all(crate::STATE)?;
    Ok(())
}
