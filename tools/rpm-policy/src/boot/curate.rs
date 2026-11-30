//! Construct a closed local-root image. Input CPIO is never extracted or executed.
use super::{
    baseline::{canonical, Baseline},
    cpio, marker, module_meta,
    pack::{self, Node},
    recipe_config, recipe_paths, HostFacts,
};
use crate::{database::DatabaseLease, sha256, Error, Result};
use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

pub(crate) struct Candidate {
    bytes: Vec<u8>,
    sha256: String,
}
impl Candidate {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

fn forbidden(path: &str) -> bool {
    path.contains("network")
        || path.contains("cloud-init")
        || path.contains("iscsi")
        || path.contains("/nfs")
        || path.contains("/nbd")
        || path.contains("dropbear")
        || path.contains("/kernel/drivers/net/")
        || path.contains("/kernel/net/")
            && !path.ends_with("/kernel/net/rfkill/rfkill.ko.xz")
            && !path.ends_with("/kernel/net/rfkill")
        || [
            "curl", "wget", "ip", "ifup", "dhclient", "nmcli", "ssh", "sshd",
        ]
        .contains(&path.rsplit('/').next().unwrap_or(""))
}

fn activation(path: &str) -> bool {
    if !recipe_paths::activation_path(path) {
        return false;
    }
    if let Some(n) = path.strip_prefix("/usr/lib/systemd/system-generators/") {
        return matches!(
            n,
            "systemd-fstab-generator"
                | "systemd-gpt-auto-generator"
                | "systemd-cryptsetup-generator"
                | "systemd-hibernate-resume-generator"
                | "dracut-rootfs-generator"
        );
    }
    if path.contains("/system-environment-generators/") || path.contains("/system-shutdown/") {
        return false;
    }
    if path.contains("/dracut/hooks/") {
        return path == "/usr/lib/dracut/hooks/initqueue/timeout/99-rootfallback.sh";
    }
    true
}

fn resolve(path: &str, target: &str) -> Result<String> {
    if target.len() > 4096 || target.bytes().any(|b| b < 32 || b == 127) {
        return Err(Error::Boot);
    }
    let full = if target.starts_with('/') {
        Path::new(target).to_path_buf()
    } else {
        Path::new(path).parent().ok_or(Error::Boot)?.join(target)
    };
    let mut parts = Vec::new();
    for c in full.components() {
        match c {
            Component::RootDir => parts.clear(),
            Component::Normal(n) => parts.push(n.to_str().ok_or(Error::Boot)?),
            Component::ParentDir => {
                parts.pop().ok_or(Error::Boot)?;
            }
            Component::CurDir => (),
            _ => return Err(Error::Boot),
        }
    }
    Ok(canonical(&format!("/{}", parts.join("/"))))
}

fn fixed_target(path: &str) -> Option<&'static str> {
    match path {
        "/init" => Some("/usr/lib/systemd/systemd"),
        "/lib" => Some("/usr/lib"),
        "/lib64" => Some("/usr/lib64"),
        "/bin" => Some("/usr/bin"),
        "/sbin" => Some("/usr/sbin"),
        "/etc/initrd-release" => Some("/usr/lib/initrd-release"),
        "/etc/os-release" => Some("/etc/initrd-release"),
        "/usr/lib/os-release" => Some("/usr/lib/initrd-release"),
        "/etc/mtab" => Some("/proc/self/mounts"),
        "/var/lock" => Some("/run/lock"),
        "/var/run" => Some("/run"),
        "/usr/bin/loginctl" => Some("/usr/bin/true"),
        "/usr/bin/dracut-getarg" | "/usr/bin/dracut-getargs" => Some("/usr/bin/dracut-util"),
        "/etc/systemd/system/default.target" | "/usr/lib/systemd/system/default.target" => {
            Some("/usr/lib/systemd/system/initrd.target")
        }
        _ => None,
    }
}

fn link(node: &Node, base: &Baseline) -> Result<()> {
    if node.mode != 0o120777 {
        return Err(Error::Boot);
    }
    let target = std::str::from_utf8(&node.data).map_err(|_| Error::Boot)?;
    let actual = resolve(&node.path, target)?;
    if let Some(expected) = fixed_target(&node.path) {
        return if actual == expected {
            Ok(())
        } else {
            Err(Error::Boot)
        };
    }
    if node.path.starts_with("/etc/systemd/system/") && recipe_paths::activation_path(&node.path) {
        let leaf = node.path.rsplit('/').next().ok_or(Error::Boot)?;
        return if actual == format!("/usr/lib/systemd/system/{leaf}") {
            Ok(())
        } else {
            Err(Error::Boot)
        };
    }
    let f = base.file(&node.path)?;
    if f.mode != 0o120777
        || f.flags & 64 != 0
        || f.user != "root"
        || f.group != "root"
        || actual != resolve(&f.path, &f.link)?
    {
        return Err(Error::Boot);
    }
    Ok(())
}

#[cfg(test)]
#[path = "curate_tests.rs"]
mod tests;

fn regular(mut n: Node, base: &Baseline, lease: &DatabaseLease) -> Result<Node> {
    let source = recipe_paths::source(&n.path);
    let f = base.file(source.as_deref().unwrap_or(&n.path))?;
    if f.flags & 64 != 0 || f.mode & 0o170000 != 0o100000 || f.user != "root" || f.group != "root" {
        return Err(Error::Ownership);
    }
    if let Some(source) = source {
        n.data = base.source(lease, &source)?;
    }
    if sha256(&n.data) != f.sha256 {
        return Err(Error::Digest);
    }
    n.mode = f.mode & !0o7022;
    Ok(n)
}

fn ancestors(nodes: &mut BTreeMap<String, Node>) -> Result<()> {
    let paths: Vec<_> = nodes.keys().cloned().collect();
    for path in paths {
        let mut p = Path::new(&path).parent();
        while let Some(parent) = p {
            let name = parent.to_str().ok_or(Error::Boot)?;
            if name.is_empty() || name == "/" {
                break;
            }
            match nodes.get(name) {
                Some(n) if n.mode & 0o170000 != 0o040000 => return Err(Error::Boot),
                Some(_) => (),
                None => {
                    nodes.insert(
                        name.into(),
                        Node {
                            path: name.into(),
                            mode: 0o040755,
                            data: Vec::new(),
                        },
                    );
                }
            }
            p = parent.parent();
        }
    }
    Ok(())
}

pub(crate) fn build(
    raw: &[u8],
    base: &Baseline,
    lease: &DatabaseLease,
    host: &HostFacts,
    nonce: &str,
    helper: &[u8],
) -> Result<Candidate> {
    if raw.len() > 128 << 20 {
        return Err(Error::Limit);
    }
    let mut input = BTreeMap::new();
    for e in cpio::parse(raw)? {
        let path = canonical(&e.path);
        if input
            .insert(
                path.clone(),
                Node {
                    path,
                    mode: e.mode,
                    data: e.data.to_vec(),
                },
            )
            .is_some()
        {
            return Err(Error::Boot);
        }
    }
    let mut nodes = BTreeMap::new();
    for mut n in input.values().cloned() {
        if recipe_paths::drop_path(&n.path)
            || marker::owned(&n.path)
            || recipe_config::generated(&n.path)
            || module_meta::generated(&n.path, &host.kernel)
        {
            continue;
        }
        if n.mode & 0o170000 == 0o040000 && n.path.contains("/dracut/hooks/") {
            continue;
        }
        if n.path.ends_with("/kernel/net") && n.mode & 0o170000 == 0o040000 {
            nodes.insert(n.path.clone(), n);
            continue;
        }
        if forbidden(&n.path) || !activation(&n.path) {
            eprintln!("candidate_refused path={} phase=activation", n.path);
            return Err(Error::Boot);
        }
        let path = n.path.clone();
        let result = match n.mode & 0o170000 {
            0o040000 => {
                n.mode = if matches!(n.path.as_str(), "/tmp" | "/var/tmp") {
                    0o041777
                } else {
                    0o040755
                };
                Ok(n)
            }
            0o020000 => {
                let (_, _, mode) = cpio::device(&n.path).ok_or(Error::Boot)?;
                n.mode = mode;
                Ok(n)
            }
            0o120000 => link(&n, base).map(|_| n),
            0o100000 => regular(n, base, lease),
            _ => Err(Error::Boot),
        };
        let n = result.inspect_err(|&e| {
            eprintln!("candidate_refused path={path} phase=source reason={e}");
        })?;
        nodes.insert(n.path.clone(), n);
    }
    for n in module_meta::derive(&input, &host.kernel)? {
        nodes.insert(n.path.clone(), n);
    }
    for n in recipe_config::nodes(&host.cmdline)?
        .into_iter()
        .chain(marker::entries(nonce, helper)?)
    {
        nodes.insert(n.path.clone(), n);
    }
    for required in [
        "/init",
        "/usr/lib/systemd/systemd",
        "/usr/bin/bash",
        "/usr/lib/dracut-lib.sh",
        "/usr/lib/systemd/system/initrd-switch-root.service",
    ] {
        if !nodes.contains_key(required) {
            return Err(Error::Boot);
        }
    }
    ancestors(&mut nodes)?;
    let bytes = pack::encode(&nodes.into_values().collect::<Vec<_>>())?;
    cpio::parse(&bytes)?;
    lease.check_lock()?;
    Ok(Candidate {
        sha256: sha256(&bytes),
        bytes,
    })
}
