//! Build-only package tool; never installed as a runtime executable.
mod package_files;
mod package_rpm;
mod release_manifest;
use aegis_desktop::{
    distro::{Distro, PackageKind},
    Result,
};
use std::{collections::BTreeMap, fs, path::PathBuf, process::Command};

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "manifest") {
        return release_manifest::run(&args[1..]);
    }
    if !args.len().is_multiple_of(2) {
        return Err("package options require key/value pairs".into());
    }
    let mut options = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        if ![
            "--release",
            "--binaries",
            "--output",
            "--arch",
            "--version",
            "--distro",
            "--client",
        ]
        .contains(&pair[0].as_str())
            || options.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err("unknown/duplicate package option".into());
        }
    }
    let get = |key| options.get(key).copied().ok_or("missing package option");
    let release = fs::canonicalize(get("--release")?)?;
    let binaries = fs::canonicalize(get("--binaries")?)?;
    let output = PathBuf::from(get("--output")?);
    let arch = get("--arch")?;
    let version = get("--version")?;
    let distro: &dyn Distro = match get("--distro")? {
        "ubuntu2404" => &aegis_desktop::distro::ubuntu2404::Ubuntu2404,
        "ubuntu2604" => &aegis_desktop::distro::ubuntu2604::Ubuntu2604,
        "debian13" => &aegis_desktop::distro::debian13::Debian13,
        "almalinux98" => &aegis_desktop::distro::almalinux98::AlmaLinux98,
        _ => return Err("unsupported package distribution".into()),
    };
    let valid_arch = match distro.package_kind() {
        PackageKind::Deb => matches!(arch, "amd64" | "arm64"),
        PackageKind::Rpm => matches!(arch, "x86_64" | "aarch64"),
    };
    if !valid_arch || version != "0.3.55-16411" {
        return Err("unsupported desktop version/architecture".into());
    }
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(release.join("bundle.manifest.json"))?)?;
    if manifest["schema"] != "aegis_release_bundle_manifest_v2" {
        return Err("complete administrative release required".into());
    }
    let client = match options.get("--client") {
        Some(path) => fs::canonicalize(path)?,
        None => release
            .join("packages")
            .join(distro.client_package_file(arch)),
    };
    validate_client(&client, distro.package_kind(), arch, version)?;
    if !Command::new("sha256sum")
        .args(["--check", "--strict", "SHA256SUMS"])
        .current_dir(&release)
        .status()?
        .success()
    {
        return Err("administrative release checksum refusal".into());
    }
    package_files::validate_tree(&release)?;
    fs::create_dir_all(&output)?;
    let stage = output.join(format!(
        ".aegis-desktop-{}-{arch}-{}",
        distro.id(),
        std::process::id()
    ));
    fs::create_dir(&stage)?;
    let result = (|| {
        package_files::payload(&stage, &release, &binaries, arch)?;
        let packages = stage.join("usr/share/aegis-desktop/packages");
        fs::create_dir_all(&packages)?;
        fs::copy(&client, packages.join(distro.client_package_file(arch)))?;
        match distro.package_kind() {
            PackageKind::Deb => package_files::deb(&stage, &output, arch, version, distro.id()),
            PackageKind::Rpm => package_rpm::build(&stage, &output, arch, version),
        }
    })();
    fs::remove_dir_all(&stage)?;
    result
}

fn validate_client(
    path: &std::path::Path,
    kind: PackageKind,
    arch: &str,
    version: &str,
) -> Result<()> {
    let output = match kind {
        PackageKind::Deb => Command::new("dpkg-deb")
            .arg("--field")
            .arg(path)
            .args(["Package", "Version", "Architecture"])
            .output()?,
        PackageKind::Rpm => Command::new("rpm")
            .args([
                "-qp",
                "--qf",
                "Package: %{NAME}\nVersion: %{VERSION}-%{RELEASE}\nArchitecture: %{ARCH}\n",
            ])
            .arg(path)
            .output()?,
    };
    let fields = String::from_utf8(output.stdout)?;
    let evr = if kind == PackageKind::Rpm {
        format!("{version}.el9")
    } else {
        version.into()
    };
    let expected = format!("Package: frivane-client\nVersion: {evr}\nArchitecture: {arch}\n");
    if !output.status.success() || fields != expected {
        return Err("exact matching client package required".into());
    }
    Ok(())
}
