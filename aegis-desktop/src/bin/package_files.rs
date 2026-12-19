use aegis_desktop::Result;
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::{fs, path::Path, process::Command};

pub fn validate_tree(path: &Path) -> Result<()> {
    for row in fs::read_dir(path)? {
        let row = row?;
        let meta = fs::symlink_metadata(row.path())?;
        if meta.is_dir() {
            validate_tree(&row.path())?;
        } else if !meta.is_file() || meta.nlink() != 1 {
            return Err("release contains a link or special file".into());
        }
    }
    Ok(())
}

pub fn payload(stage: &Path, release: &Path, binaries: &Path, arch: &str) -> Result<()> {
    for dir in [
        "DEBIAN",
        "usr/bin",
        "usr/libexec",
        "usr/share/applications",
        "usr/share/polkit-1/actions",
        "usr/share/icons/hicolor/scalable/apps",
        "usr/share/aegis-desktop",
        "usr/share/doc/aegis-desktop",
    ] {
        fs::create_dir_all(stage.join(dir))?;
    }
    for (name, dest) in [
        ("aegis-desktop", "usr/bin/aegis-desktop"),
        ("aegis-desktop-helper", "usr/libexec/aegis-desktop-helper"),
    ] {
        let bytes = fs::read(binaries.join(name))?;
        let machine = if matches!(arch, "amd64" | "x86_64") {
            62
        } else {
            183
        };
        if bytes.len() < 20
            || &bytes[..4] != b"\x7fELF"
            || bytes[4] != 2
            || bytes[5] != 1
            || u16::from_le_bytes([bytes[18], bytes[19]]) != machine
        {
            return Err("desktop binary architecture mismatch".into());
        }
        fs::write(stage.join(dest), bytes)?;
        fs::set_permissions(stage.join(dest), fs::Permissions::from_mode(0o755))?;
    }
    std::os::unix::fs::symlink("aegis-desktop", stage.join("usr/bin/frivane-desktop"))?;
    for (dest, bytes) in [
        (
            "usr/share/applications/dev.aegis.desktop.desktop",
            include_bytes!("../../packaging/dev.aegis.desktop.desktop").as_slice(),
        ),
        (
            "usr/share/polkit-1/actions/dev.aegis.desktop.policy",
            include_bytes!("../../packaging/dev.aegis.desktop.policy").as_slice(),
        ),
        (
            "usr/share/icons/hicolor/scalable/apps/dev.aegis.desktop.svg",
            include_bytes!("../../packaging/dev.aegis.desktop.svg").as_slice(),
        ),
    ] {
        fs::write(stage.join(dest), bytes)?;
    }
    for name in [
        "LICENSE-MIT",
        "LICENSE-APACHE",
        "NOTICE",
        "THIRD-PARTY-NOTICES",
    ] {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name);
        fs::copy(source, stage.join("usr/share/doc/aegis-desktop").join(name))?;
    }
    if !Command::new("tar")
        .arg("-C")
        .arg(release)
        .arg("-czf")
        .arg(stage.join("usr/share/aegis-desktop/release.tar.gz"))
        .arg(".")
        .status()?
        .success()
    {
        return Err("release archive failed".into());
    }
    Ok(())
}

pub fn deb(stage: &Path, output: &Path, arch: &str, version: &str, distro: &str) -> Result<()> {
    fs::write(
        stage.join("DEBIAN/control"),
        aegis_desktop::distro::package::deb_control(distro, arch, version)?,
    )?;
    md5sums(stage)?;
    let name = format!("frivane-desktop_{version}_{arch}.{distro}.deb");
    let file = output.join(&name);
    if file.exists() {
        return Err("desktop package output already exists".into());
    }
    if !Command::new("dpkg-deb")
        .args(["--root-owner-group", "--build"])
        .arg(stage)
        .arg(&file)
        .status()?
        .success()
    {
        return Err("dpkg-deb failed".into());
    }
    receipt(&file, output, &name)
}

pub fn receipt(file: &Path, output: &Path, name: &str) -> Result<()> {
    let hash = format!("{:x}", Sha256::digest(fs::read(file)?));
    fs::write(
        output.join(format!("{name}.sha256")),
        format!("{hash}  {name}\n"),
    )?;
    println!("{name} {hash}");
    Ok(())
}

fn md5sums(stage: &Path) -> Result<()> {
    fn visit(root: &Path, dir: &Path, rows: &mut Vec<String>) -> Result<()> {
        for item in fs::read_dir(dir)? {
            let path = item?.path();
            if path.is_symlink() {
                continue;
            } else if path.is_dir() {
                visit(root, &path, rows)?;
            } else {
                let name = path
                    .strip_prefix(root)?
                    .to_str()
                    .ok_or("non UTF-8 package path")?;
                let out = Command::new("md5sum")
                    .arg(name)
                    .current_dir(root)
                    .output()?;
                if !out.status.success() {
                    return Err("md5sum failed".into());
                }
                rows.push(String::from_utf8(out.stdout)?);
            }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    visit(stage, &stage.join("usr"), &mut rows)?;
    rows.sort();
    fs::write(stage.join("DEBIAN/md5sums"), rows.concat())?;
    Ok(())
}
