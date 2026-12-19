//! Build an EL9 companion RPM from the same validated payload as the DEBs.
use aegis_desktop::Result;
use std::{fs, path::Path, process::Command};

pub fn build(stage: &Path, output: &Path, arch: &str, version: &str) -> Result<()> {
    let top = stage.join("rpmbuild");
    for name in ["BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"] {
        fs::create_dir_all(top.join(name))?;
    }
    let root = fs::canonicalize(stage)?;
    let top = fs::canonicalize(top)?;
    // Paths are substituted into an RPM recipe, not passed to a shell by Rust.
    // Reject RPM/shell macro syntax before this build-only interpolation.
    for path in [&root, &top] {
        if !path.to_str().is_some_and(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        }) {
            return Err("RPM build paths must contain only literal path characters".into());
        }
    }
    let spec = top.join("SPECS/aegis-desktop.spec");
    let source = include_str!("../../packaging/aegis-desktop.spec.in")
        .replace("@PAYLOAD@", root.to_str().ok_or("invalid stage path")?)
        .replace(
            "@RELEASE@",
            version
                .strip_prefix("0.3.55-")
                .ok_or("unsupported RPM version")?,
        );
    fs::write(&spec, source)?;
    if !Command::new("rpmbuild")
        .args(["-bb", "--target", arch, "--define"])
        .arg(format!("_topdir {}", top.display()))
        .arg(&spec)
        .status()?
        .success()
    {
        return Err("desktop rpmbuild refused".into());
    }
    let name = format!("frivane-desktop-{version}.el9.{arch}.rpm");
    let target = output.join(&name);
    if target.exists() {
        return Err("desktop output already exists".into());
    }
    fs::copy(top.join("RPMS").join(arch).join(&name), &target)?;
    super::package_files::receipt(&target, output, &name)
}
