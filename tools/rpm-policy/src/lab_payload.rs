//! Только лабораторная сборка клиента. Стенд не собирает сервер и не включает службы.
use crate::{payload, Error, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn copy(source: &Path, destination: &Path, mode: u32) -> Result<()> {
    if !source.symlink_metadata()?.is_file() {
        return Err(Error::Format);
    }
    fs::create_dir_all(destination.parent().ok_or(Error::Format)?)?;
    if destination.symlink_metadata().is_ok() {
        return Err(Error::Changed);
    }
    fs::copy(source, destination)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(destination, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn helper_source(repo: &Path, path: &str) -> Result<(PathBuf, u32)> {
    let relative = path
        .strip_prefix("usr/local/lib/aegis/helpers/")
        .ok_or(Error::Format)?;
    let source = match relative {
        "lib/aegis-auto-terminal-hook" => {
            repo.join("packaging/systemd/system-shutdown/aegis-auto-terminal-hook")
        }
        "lib/aegis-client-gateway-slice.conf" => {
            repo.join("packaging/systemd/aegis-client-gateway-slice.conf")
        }
        "lib/aegis-gateway.sysusers.conf" => repo.join("packaging/sysusers.d/aegis-gateway.conf"),
        _ => repo.join("scripts").join(relative),
    };
    let mode = if relative == "lib/aegis_gateway_client_sandbox.py" {
        0o555
    } else if relative == "lib/aegis-gateway.sysusers.conf" {
        0o644
    } else if relative.starts_with("lib/aegis_auto_")
        || relative.ends_with(".py")
        || relative.starts_with("lib/aegis_gateway_tomli/")
        || matches!(
            relative,
            "lib/aegis-auto-terminal-hook" | "lib/aegis-client-gateway-slice.conf"
        )
    {
        0o500
    } else {
        0o755
    };
    Ok((source, mode))
}

fn prepare_rootfs(repo: &Path, rootfs: &Path) -> Result<()> {
    for row in payload::entries(payload::MANIFEST)? {
        if row.source != "rootfs" || rootfs.join(row.relative).exists() {
            continue;
        }
        let (source, mode) = if let Some(unit) = row.relative.strip_prefix("etc/systemd/system/") {
            (repo.join("packaging/systemd").join(unit), 0o644)
        } else {
            helper_source(repo, row.relative)?
        };
        copy(&source, &rootfs.join(row.relative), mode)?;
    }
    Ok(())
}

fn base_files(
    repo: &Path,
    client: &Path,
    destination: &Path,
    files: &mut Vec<String>,
) -> Result<()> {
    for (source, path, mode) in [
        (client.into(), "usr/local/bin/aegis-client", 0o755),
        (
            repo.join("packaging/systemd/aegis-client.service"),
            "usr/lib/systemd/system/aegis-client.service",
            0o644,
        ),
        (
            repo.join("packaging/systemd-preset/90-aegis-client.preset"),
            "usr/lib/systemd/system-preset/90-aegis-client.preset",
            0o644,
        ),
        (
            repo.join("packaging/tmpfiles/aegis-client.conf"),
            "usr/lib/tmpfiles.d/aegis-client.conf",
            0o644,
        ),
        (
            repo.join("packaging/env/aegis-client.env.example"),
            "etc/default/aegis-client",
            0o644,
        ),
        (
            repo.join("packaging/debian/README.client.Debian"),
            "usr/share/doc/aegis/README.client.Debian",
            0o644,
        ),
        (
            repo.join("config.example.toml"),
            "usr/share/aegis/examples/config.example.toml",
            0o644,
        ),
    ] {
        copy(&source, &destination.join(path), mode)?;
        files.push(format!("/{path}"));
    }
    Ok(())
}

fn render_unit(destination: &Path) -> Result<()> {
    let unit = destination.join("usr/lib/systemd/system/aegis-client.service");
    let mut rendered = fs::read_to_string(&unit)?;
    for (token, value) in [
        ("__AEGIS_CLIENT_ENV_FILE__", "/etc/default/aegis-client"),
        ("__AEGIS_CLIENT_STATE_DIR__", "/var/lib/aegis-client"),
        ("__AEGIS_CLIENT_BIN__", "/usr/local/bin/aegis-client"),
        ("__AEGIS_CLIENT_CONFIG__", "/etc/aegis/client/aegis.toml"),
        (
            "__AEGIS_CLIENT_RUNTIME_EVENTS_JSONL__",
            "/var/log/aegis-client/runtime-events.jsonl",
        ),
    ] {
        rendered = rendered.replace(token, value);
    }
    if rendered.contains("__AEGIS_") {
        return Err(Error::Format);
    }
    fs::write(unit, rendered)?;
    Ok(())
}

fn documentation(repo: &Path, destination: &Path, files: &mut Vec<String>) -> Result<()> {
    for dir in [
        "etc/aegis",
        "etc/aegis/client",
        "var/lib/aegis-client",
        "var/log/aegis-client",
    ] {
        fs::create_dir_all(destination.join(dir))?;
    }
    let sbom = "usr/share/doc/aegis-client/third-party/tomli/tomli-2.3.1.cdx.json";
    copy(
        &repo.join("packaging/python-vendor/tomli-2.3.1.cdx.json"),
        &destination.join(sbom),
        0o644,
    )?;
    files.push(format!("/{sbom}"));
    for name in [
        "LICENSE-MIT",
        "LICENSE-APACHE",
        "NOTICE",
        "THIRD-PARTY-NOTICES",
    ] {
        let path = format!("usr/share/doc/aegis-client/{name}");
        copy(&repo.join(name), &destination.join(&path), 0o644)?;
        files.push(format!("/{path}"));
    }
    for (source, target) in [
        ("third_party/h2/LICENSE", "h2/LICENSE"),
        (
            "third_party/tungstenite/LICENSE-MIT",
            "tungstenite/LICENSE-MIT",
        ),
        (
            "third_party/tungstenite/LICENSE-APACHE",
            "tungstenite/LICENSE-APACHE",
        ),
        (
            "third_party/quinn-proto/LICENSE-MIT",
            "quinn-proto/LICENSE-MIT",
        ),
        (
            "third_party/quinn-proto/LICENSE-APACHE",
            "quinn-proto/LICENSE-APACHE",
        ),
        ("scripts/lib/aegis_gateway_tomli/LICENSE", "tomli/LICENSE"),
    ] {
        let path = format!("usr/share/doc/aegis-client/third-party/{target}");
        copy(&repo.join(source), &destination.join(&path), 0o644)?;
        files.push(format!("/{path}"));
    }
    Ok(())
}

pub fn stage(repo: &Path, client: &Path, destination: &Path) -> Result<Vec<String>> {
    if destination.exists() {
        return Err(Error::Changed);
    }
    fs::create_dir(destination)?;
    let rootfs = tempfile::tempdir()?;
    prepare_rootfs(repo, rootfs.path())?;
    let extension = payload::stage(rootfs.path(), repo, destination)?;
    let mut files: Vec<_> = extension
        .lines()
        .filter(|l| !l.starts_with("%dir "))
        .map(|s| s.to_string())
        .collect();
    base_files(repo, client, destination, &mut files)?;
    render_unit(destination)?;
    documentation(repo, destination, &mut files)?;
    payload::verify(rootfs.path(), repo, destination)?;
    Ok(files)
}

pub fn spec(
    files: &[String],
    version: &str,
    variant: &str,
    arch: &str,
    stage: &Path,
    source_sha: &str,
    license: &str,
) -> Result<String> {
    if license.is_empty()
        || license.len() > 16384
        || !license
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .()+-".contains(&b))
        || version.is_empty()
        || version.len() > 64
        || files.is_empty()
        || files.iter().any(|p| {
            !crate::package::canonical_path(p)
                || p.bytes()
                    .any(|b| !(b.is_ascii_alphanumeric() || b"/_-.@".contains(&b)))
        })
        || !matches!(variant, "a" | "b")
        || arch != "x86_64"
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || source_sha.len() != 40
        || !source_sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Format);
    }
    let stage = stage.to_str().ok_or(Error::Format)?;
    if !stage
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
    {
        return Err(Error::Format);
    }
    let mut dirs: BTreeSet<String> = [
        "%dir /etc/aegis",
        "%dir /etc/aegis/client",
        "%dir /var/lib/aegis-client",
        "%dir /var/log/aegis-client",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for file in files {
        let mut parent = Path::new(file).parent();
        while let Some(p) = parent {
            if let Some(p) = p.to_str() {
                if p.starts_with("/usr/local/lib/aegis")
                    || p.starts_with("/usr/share/aegis")
                    || p.starts_with("/usr/share/doc/aegis-client")
                {
                    dirs.insert(format!("%dir {p}"));
                }
            }
            parent = p.parent();
        }
    }
    let list = dirs
        .into_iter()
        .chain(files.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n");
    Ok(format!("Name: aegis-client\nVersion: {version}\nRelease: 1.lab.{variant}.el9\nSummary: Inert laboratory client files from {source_sha}\nLicense: {license}\nBuildArch: {arch}\nAutoReqProv: no\n%global __strip /bin/true\n%global debug_package %{{nil}}\n%description\nLaboratory only. Source {source_sha}. No full-mode admission and no service activation.\n%prep\n%build\n%install\nmkdir -p %{{buildroot}}\ncp -a {stage}/. %{{buildroot}}/\n%pre\nif [ -x /run/aegis-rpm-lab/transaction-probe ]; then\n /run/aegis-rpm-lab/transaction-probe\nfi\n%files\n%defattr(-,root,root,-)\n{list}\n"))
}
