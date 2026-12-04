//! Host collector uses retained openat descriptors and repeats both PID1 and namespace reads.
use super::{config, digest, mounts, need, packages, unit, Evidence, Result};
use crate::actors::{Observer, Systemd};
use crate::debian13::reader::Reader;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];
const GENERATOR_DIRS: &[&str] = &[
    "/run/systemd/system-generators",
    "/etc/systemd/system-generators",
    "/usr/local/lib/systemd/system-generators",
    "/usr/lib/systemd/system-generators",
    "/lib/systemd/system-generators",
];
const BIN_DIRS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/bin",
    "/sbin",
];

fn io<T>(value: crate::debian13::error::Result<T>) -> Result<T> {
    value.map_err(|_| "trusted_read_failed")
}

/// Only the platform's standard root-owned merged-/usr links are followed.
fn canonical(reader: &mut Reader, path: &str) -> Result<String> {
    for (prefix, target) in [
        ("/lib", "usr/lib"),
        ("/bin", "usr/bin"),
        ("/sbin", "usr/sbin"),
    ] {
        if (path == prefix || path.starts_with(&format!("{prefix}/")))
            && !io(reader.absent(prefix))?
        {
            if let Some(link) = io(reader.alias(prefix))? {
                need(
                    link == target.as_bytes() || link == format!("/{target}").as_bytes(),
                    "search_alias",
                )?;
                return Ok(format!("/{target}{}", &path[prefix.len()..]));
            }
        }
    }
    Ok(path.into())
}

fn absence(reader: &mut Reader, evidence: &mut Evidence, path: &str) -> Result<()> {
    let path = canonical(reader, path)?;
    need(io(reader.absent(&path))?, "cloud_path_present")?;
    evidence.absent_paths.push(path);
    Ok(())
}

pub(super) fn proc_read(path: &str, maximum: u64) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "cmdline_read")?;
    let mut raw = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "cmdline_read")?;
    need(
        !raw.is_empty() && raw.len() as u64 <= maximum && raw.is_ascii(),
        "cmdline_encoding",
    )?;
    Ok(raw)
}

fn proc_cmdline() -> Result<Vec<u8>> {
    let raw = proc_read("/proc/cmdline", 8192)?;
    let text = std::str::from_utf8(&raw).map_err(|_| "cmdline_encoding")?;
    need(
        !text.split_ascii_whitespace().any(|word| {
            let word = word.trim_matches('"');
            let key = word.split('=').next().unwrap_or("");
            key == "ds"
                || key == "datasource"
                || key.starts_with("cloud")
                || key.starts_with("ci.")
                || key == "seedfrom"
        }),
        "cloud_cmdline",
    )?;
    Ok(raw)
}

fn files(reader: &mut Reader, evidence: &mut Evidence) -> Result<()> {
    let raw = io(reader.read("/var/lib/dpkg/status", 32 << 20, 0o644))?;
    evidence.package_states = packages::states(&raw)?;
    packages::absent(&evidence.package_states)?;
    need(
        io(reader.names("/var/lib/dpkg/updates"))?.is_some_and(|names| names.is_empty()),
        "dpkg_updates",
    )?;
    for path in [
        "/var/lib/cloud",
        "/run/cloud-init",
        "/var/log/cloud-init.log",
        "/var/log/cloud-init-output.log",
        "/usr/lib/cloud-init",
        "/usr/local/lib/cloud-init",
    ] {
        absence(reader, evidence, path)?;
    }
    // Data never grants admission by itself. Only passive network YAML can be
    // retained; all package/executable/generator/seed/graph checks still apply.
    for name in io(reader.names("/etc/cloud"))?.unwrap_or_default() {
        if name == "cloud-init.disabled" {
            let path = "/etc/cloud/cloud-init.disabled";
            let raw = io(reader.read(path, 4096, 0o644))?;
            evidence.configuration.insert(path.into(), digest(&raw));
            continue;
        }
        need(name == "cloud.cfg.d", "cloud_config_present")?;
        let paths = io(reader.names("/etc/cloud/cloud.cfg.d"))?.ok_or("cloud_config_directory")?;
        need(paths.len() <= 64, "cloud_config_bound")?;
        for leaf in paths {
            need(
                leaf.ends_with(".cfg")
                    && !leaf.starts_with('.')
                    && leaf.len() <= 128
                    && leaf
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b)),
                "cloud_config_name",
            )?;
            let path = format!("/etc/cloud/cloud.cfg.d/{leaf}");
            let raw = io(reader.read(&path, 65536, 0o644))?;
            config::passive_network(&raw)?;
            evidence.configuration.insert(path, digest(&raw));
        }
    }
    // systemd-sysv-generator can synthesize cloud units even when no native
    // fragment exists. Its script and runlevel inputs must be absent too.
    for dir in [
        "/etc/init.d",
        "/etc/rc0.d",
        "/etc/rc1.d",
        "/etc/rc2.d",
        "/etc/rc3.d",
        "/etc/rc4.d",
        "/etc/rc5.d",
        "/etc/rc6.d",
        "/etc/rcS.d",
    ] {
        let names = io(reader.names(dir))?.unwrap_or_default();
        need(
            !names.iter().any(|name| {
                let raw = name.as_bytes();
                let leaf = if raw.len() > 3
                    && matches!(raw[0], b'S' | b'K')
                    && raw[1].is_ascii_digit()
                    && raw[2].is_ascii_digit()
                {
                    &name[3..]
                } else {
                    name.as_str()
                };
                unit::cloud(leaf)
            }),
            "cloud_sysv_present",
        )?;
    }
    for original in BIN_DIRS {
        let dir = canonical(reader, original)?;
        let names = io(reader.names(&dir))?.unwrap_or_default();
        need(
            !names.iter().any(|name| name.starts_with("cloud-init")),
            "cloud_executable_present",
        )?;
        for leaf in ["cloud-init", "cloud-init-generator"] {
            absence(reader, evidence, &format!("{dir}/{leaf}"))?;
        }
    }
    for original in GENERATOR_DIRS {
        let dir = canonical(reader, original)?;
        let names = io(reader.names(&dir))?.unwrap_or_default();
        need(
            !names.iter().any(|name| unit::cloud(name)),
            "cloud_generator_present",
        )?;
        absence(reader, evidence, &format!("{dir}/cloud-init-generator"))?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct Inventory {
    fragments: BTreeMap<String, String>,
    edges: BTreeMap<String, BTreeSet<String>>,
    links: BTreeMap<String, String>,
}

fn dependency_dir(leaf: &str) -> Option<&str> {
    [".wants", ".requires", ".upholds"]
        .iter()
        .find_map(|suffix| leaf.strip_suffix(suffix))
}

fn inventory(reader: &mut Reader) -> Result<Inventory> {
    let mut out = Inventory {
        fragments: BTreeMap::new(),
        edges: BTreeMap::new(),
        links: BTreeMap::new(),
    };
    let mut seen = BTreeSet::new();
    for original in UNIT_DIRS {
        let dir = canonical(reader, original)?;
        if !seen.insert(dir.clone()) {
            continue;
        }
        let names = io(reader.names(&dir))?.unwrap_or_default();
        for leaf in names {
            let path = format!("{dir}/{leaf}");
            if let Some(parent) = dependency_dir(&leaf) {
                need(unit::name(parent), "graph_parent")?;
                let children = io(reader.names(&path))?.ok_or("graph_disappeared")?;
                for child in children {
                    if !unit::cloud(parent) && !unit::cloud(&child) {
                        continue;
                    }
                    need(unit::name(&child), "graph_child")?;
                    let link = format!("{path}/{child}");
                    let target = io(reader.alias(&link))?.ok_or("graph_not_symlink")?;
                    let target = String::from_utf8(target).map_err(|_| "graph_encoding")?;
                    need(
                        [
                            format!("/usr/lib/systemd/system/{child}"),
                            format!("/lib/systemd/system/{child}"),
                            format!("../{child}"),
                        ]
                        .contains(&target),
                        "graph_target",
                    )?;
                    out.links.insert(link, target);
                    out.edges
                        .entry(parent.into())
                        .or_default()
                        .insert(child.clone());
                    need(unit::cloud(parent), "cloud_enabled_by_dependency")?;
                }
            } else if unit::cloud(&leaf) && leaf.ends_with(".d") {
                need(
                    io(reader.names(&path))?.is_some_and(|names| names.is_empty()),
                    "cloud_override",
                )?;
            } else if unit::cloud(&leaf) {
                need(unit::name(&leaf) && !leaf.ends_with(".d"), "cloud_override")?;
                need(
                    out.fragments.insert(leaf, path).is_none(),
                    "cloud_shadow_fragment",
                )?;
            } else if ["service.d", "socket.d", "target.d"].contains(&leaf.as_str()) {
                need(
                    io(reader.names(&path))?.is_none_or(|names| names.is_empty()),
                    "generic_override",
                )?;
            }
        }
    }
    Ok(out)
}

fn show(observer: &mut impl Observer, id: &str) -> Result<BTreeMap<String, String>> {
    let mut argv = vec!["show", "--no-pager", id];
    for key in unit::FIELDS {
        argv.extend(["-p", key]);
    }
    unit::properties(&observer.run(&argv).map_err(|_| "pid1_query_failed")?)
}

fn manager_paths(observer: &mut impl Observer) -> Result<()> {
    let raw = observer
        .run(&["show", "--no-pager", "-p", "UnitPath"])
        .map_err(|_| "pid1_query_failed")?;
    let value = raw
        .strip_prefix("UnitPath=")
        .and_then(|v| v.strip_suffix('\n'))
        .ok_or("pid1_search_path")?;
    let expected: Vec<_> = UNIT_DIRS
        .iter()
        .copied()
        .filter(|dir| *dir != "/lib/systemd/system")
        .collect();
    need(
        value.split(' ').collect::<Vec<_>>() == expected,
        "pid1_search_path",
    )
}

fn listed(observer: &mut impl Observer) -> Result<BTreeSet<String>> {
    let raw = observer
        .run(&[
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
            "cloud-init*",
            "cloud-config*",
            "cloud-final*",
        ])
        .map_err(|_| "pid1_query_failed")?;
    let mut result = BTreeSet::new();
    for line in raw.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        need(
            fields.len() >= 4
                && unit::name(fields[0])
                && unit::cloud(fields[0])
                && result.insert(fields[0].into()),
            "pid1_list",
        )?;
    }
    Ok(result)
}

fn fragment(reader: &mut Reader, id: &str) -> Result<Option<String>> {
    let mut found = None;
    for original in UNIT_DIRS {
        let dir = canonical(reader, original)?;
        // Prefix and type-wide drop-ins may contribute executable roles.
        for drop in unit::dropins(id) {
            need(
                io(reader.names(&format!("{dir}/{drop}")))?.is_none_or(|names| names.is_empty()),
                "unit_dropin",
            )?;
        }
        let path = format!("{dir}/{id}");
        if !io(reader.absent(&path))? {
            // Duplicate canonical paths are the merged-/usr alias only.
            need(
                found.as_ref().is_none_or(|prior| prior == &path),
                "unit_shadow_fragment",
            )?;
            found = Some(path);
        }
    }
    Ok(found)
}

fn closure(
    reader: &mut Reader,
    observer: &mut impl Observer,
    evidence: &mut Evidence,
    graph: &Inventory,
    pid1: &BTreeSet<String>,
) -> Result<()> {
    let mut queue: BTreeSet<String> = graph
        .fragments
        .keys()
        .cloned()
        .chain(pid1.iter().cloned())
        .chain(graph.edges.keys().cloned())
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = queue.pop_first() {
        need(
            seen.len() < 128
                && seen.insert(id.clone())
                && id.ends_with(".service")
                && !id.contains('@'),
            "graph_bound_or_role",
        )?;
        let found = fragment(reader, &id)?;
        let props = show(observer, &id)?;
        let mut pulls = graph.edges.get(&id).cloned().unwrap_or_default();
        if let Some(path) = &found {
            let raw = io(reader.read(path, 65536, 0o644))?;
            let parsed = unit::parse(&raw)?;
            absence(reader, evidence, &parsed.executable)?;
            // systemctl serializes ExecStart as a structure; require exact path
            // and argv start, and reject a second command or an ignored failure.
            let effective = &props["ExecStart"];
            need(
                effective.starts_with(&format!(
                    "{{ path={} ; argv[]={} ; ignore_errors=no ; ",
                    parsed.executable,
                    parsed.argv.join(" ")
                )) && effective.matches("{ path=").count() == 1
                    && effective.ends_with(" }"),
                "pid1_effective_exec",
            )?;
            pulls.extend(parsed.pulls);
            evidence.fragments.insert(path.clone(), digest(&raw));
        } else {
            need(props["ExecStart"].is_empty(), "pid1_orphan_exec")?;
        }
        let fragment = found.as_deref().unwrap_or("");
        unit::quiet(&props, &id, fragment)?;
        let effective_pulls: BTreeSet<String> = ["Wants", "Requires"]
            .iter()
            .flat_map(|key| props[*key].split_ascii_whitespace().map(String::from))
            .collect();
        // A missing fragment is rejected by systemd before dependency jobs are
        // constructed. Its .wants directory still belongs in the inventory,
        // but does not authorize executing (or dropping) a live dependency.
        // Require the manager to agree that no effective pull was loaded.
        // A loaded unit with a missing executable has no such protection: its
        // complete outgoing closure must still pass the ordinary checks.
        if found.is_none() {
            need(effective_pulls.is_empty(), "orphan_effective_dependency")?;
            if !pulls.is_empty() {
                evidence.blocked_dependency_roots.push(id.clone());
            }
            pulls.clear();
        } else {
            need(pulls == effective_pulls, "effective_graph_mismatch")?;
        }
        for dependency in pulls {
            need(unit::name(&dependency), "effective_graph_name")?;
            if !seen.contains(&dependency) {
                queue.insert(dependency);
            }
        }
        // Do not export argv or arbitrary effective property content.
        let public: BTreeMap<String, String> = [
            "Id",
            "LoadState",
            "ActiveState",
            "SubState",
            "UnitFileState",
            "FragmentPath",
            "NeedDaemonReload",
            "MainPID",
            "ControlPID",
            "InactiveExitTimestampMonotonic",
            "ActiveEnterTimestampMonotonic",
            "ExecMainStartTimestampMonotonic",
            "ExecMainExitTimestampMonotonic",
        ]
        .into_iter()
        .map(|key| (key.into(), props[key].clone()))
        .collect();
        evidence.closed_units.insert(id, public);
    }
    Ok(())
}

pub(super) fn host(evidence: &mut Evidence) -> Result<()> {
    need(
        unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0,
        "root_required",
    )?;
    let mut reader = io(Reader::system())?;
    let mut observer = Systemd::new();
    observe(&mut reader, &mut observer, evidence)
}

pub(super) fn observe(
    reader: &mut Reader,
    observer: &mut impl Observer,
    evidence: &mut Evidence,
) -> Result<()> {
    observe_with_cmdline(reader, observer, evidence, &mut proc_cmdline)
}

fn observe_with_cmdline(
    reader: &mut Reader,
    observer: &mut impl Observer,
    evidence: &mut Evidence,
    read_cmdline: &mut impl FnMut() -> Result<Vec<u8>>,
) -> Result<()> {
    let cmdline = read_cmdline()?;
    files(reader, evidence)?;
    manager_paths(observer)?;
    let graph = inventory(reader)?;
    evidence.graph_sha256 = digest(format!("{graph:?}").as_bytes());
    let pid1 = listed(observer)?;
    closure(reader, observer, evidence, &graph, &pid1)?;
    let mut repeated = Evidence::new("host");
    closure(reader, observer, &mut repeated, &graph, &pid1)?;
    need(
        evidence.fragments == repeated.fragments
            && evidence.closed_units == repeated.closed_units
            && evidence.blocked_dependency_roots == repeated.blocked_dependency_roots,
        "pid1_generation_changed",
    )?;
    need(
        listed(observer)? == pid1 && inventory(reader)? == graph && read_cmdline()? == cmdline,
        "cloud_namespace_changed",
    )?;
    manager_paths(observer)?;
    io(reader.revalidate())?;
    evidence.absent_paths.sort();
    evidence.absent_paths.dedup();
    evidence.generation_sha256 =
        digest(format!("{}:{}", reader.proof_digest(), digest(&cmdline)).as_bytes());
    evidence.rechecked = true;
    Ok(())
}

#[cfg(test)]
pub(super) fn fixture_observe(
    reader: &mut Reader,
    observer: &mut impl Observer,
    evidence: &mut Evidence,
) -> Result<()> {
    observe_with_cmdline(reader, observer, evidence, &mut || {
        Ok(b"root=UUID=fixture\n".to_vec())
    })
}

/// Mounted-root observation has no systemctl, chroot, loader or mounted-root
/// executable invocation. The native image's caller must still authenticate
/// its frozen ELF closure and bind this observation to a changed normal boot.
pub(super) fn mounted(evidence: &mut Evidence, path: &str) -> Result<()> {
    mounted_with(evidence, path, |_| Ok(()))
}

/// Keep every mounted-root descriptor alive through the gate's publication,
/// then recheck again. A receipt returned after dropping them cannot close the
/// observation/publication boundary by itself.
pub(super) fn mounted_with(
    evidence: &mut Evidence,
    path: &str,
    publish: impl FnOnce(&Evidence) -> Result<()>,
) -> Result<()> {
    need(
        unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0,
        "root_required",
    )?;
    let (mut reader, anchor) = io(Reader::mounted(path))?;
    let mountinfo = proc_read("/proc/self/mountinfo", 4 << 20)?;
    mounts::verify(&mountinfo, path)?;
    let cmdline = proc_cmdline()?;
    disk_observe(&mut reader, evidence)?;
    need(proc_cmdline()? == cmdline, "cloud_cmdline_changed")?;
    need(
        proc_read("/proc/self/mountinfo", 4 << 20)? == mountinfo,
        "cloud_mounts_changed",
    )?;
    io(anchor.revalidate())?;
    evidence.generation_sha256 = digest(
        format!(
            "{}:{}:{}",
            evidence.generation_sha256,
            digest(&mountinfo),
            digest(&cmdline)
        )
        .as_bytes(),
    );
    publish(evidence)?;
    io(reader.revalidate())?;
    io(anchor.revalidate())?;
    need(
        proc_cmdline()? == cmdline && proc_read("/proc/self/mountinfo", 4 << 20)? == mountinfo,
        "cloud_boundary_changed",
    )?;
    Ok(())
}

fn disk_observe(reader: &mut Reader, evidence: &mut Evidence) -> Result<()> {
    files(reader, evidence)?;
    let graph = inventory(reader)?;
    evidence.graph_sha256 = digest(format!("{graph:?}").as_bytes());
    let mut queue: BTreeSet<String> = graph
        .fragments
        .keys()
        .cloned()
        .chain(graph.edges.keys().cloned())
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = queue.pop_first() {
        need(
            seen.len() < 128
                && seen.insert(id.clone())
                && id.ends_with(".service")
                && !id.contains('@'),
            "graph_bound_or_role",
        )?;
        let found = fragment(reader, &id)?;
        let mut pulls = graph.edges.get(&id).cloned().unwrap_or_default();
        if let Some(path) = found {
            let raw = io(reader.read(&path, 65536, 0o644))?;
            let parsed = unit::parse(&raw)?;
            absence(reader, evidence, &parsed.executable)?;
            pulls.extend(parsed.pulls);
            evidence.fragments.insert(path, digest(&raw));
        } else {
            if !pulls.is_empty() {
                evidence.blocked_dependency_roots.push(id.clone());
            }
            pulls.clear();
        }
        for dependency in pulls {
            if !seen.contains(&dependency) {
                queue.insert(dependency);
            }
        }
    }
    need(inventory(reader)? == graph, "cloud_namespace_changed")?;
    io(reader.revalidate())?;
    evidence.absent_paths.sort();
    evidence.absent_paths.dedup();
    evidence.generation_sha256 = reader.proof_digest();
    evidence.rechecked = true;
    Ok(())
}

#[cfg(test)]
pub(super) fn fixture_mounted(reader: &mut Reader, evidence: &mut Evidence) -> Result<()> {
    disk_observe(reader, evidence)
}

#[cfg(test)]
pub(super) fn fixture_mounted_publish(
    reader: &mut Reader,
    evidence: &mut Evidence,
    publish: impl FnOnce(&Evidence) -> Result<()>,
) -> Result<()> {
    disk_observe(reader, evidence)?;
    publish(evidence)?;
    io(reader.revalidate())
}
