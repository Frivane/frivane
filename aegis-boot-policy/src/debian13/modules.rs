//! Индексы строятся из издательского modinfo; двоичные непросмотренные кэши не допускаются.
use super::error::{need, refuse, Result};
use super::publisher::{self, Module};
use std::collections::{BTreeMap, BTreeSet};
mod index;

const REMOTE: &[&str] = &[
    "net/",
    "drivers/net/",
    "drivers/infiniband/",
    "drivers/nvme/target/",
    "fs/nfs/",
    "fs/nfs_common/",
    "fs/lockd/",
    "fs/netfs/",
    "fs/cifs/",
    "fs/smb/",
    "fs/ceph/",
];
const REMOTE_LEAVES: &[&str] = &[
    "nbd",
    "rbd",
    "drbd",
    "aoe",
    "rnbd_client",
    "rnbd_server",
    "scsi_transport_srp",
    "libsrp",
    "iscsi_ibft",
    "iscsi_boot_sysfs",
    "iscsi_tcp",
    "libiscsi",
    "libiscsi_tcp",
    "scsi_transport_iscsi",
    "libfc",
    "libfcoe",
    "fcoe",
    "scsi_transport_fc",
    "hv_storvsc", // Requires the excluded FC transport.
    "lpfc",
    "qla2xxx",
    "mptfc",
    "nvme_fabrics",
    "nvme_fc",
    "nvme_rdma",
    "nvme_tcp",
];
const LOCAL: &[&str] = &[
    "arch/x86/crypto/",
    "crypto/",
    "block/",
    "drivers/ata/",
    "drivers/block/",
    "drivers/cdrom/",
    "drivers/scsi/",
    "drivers/virtio/",
    "drivers/nvme/host/",
    "drivers/md/",
    "drivers/pci/",
    "drivers/acpi/",
    "drivers/dax/",
    "drivers/firmware/",
    "drivers/usb/host/",
    "drivers/usb/storage/",
    "drivers/usb/common/",
    "drivers/usb/core/",
    "drivers/hid/",
    "drivers/input/",
    "drivers/rtc/",
    "drivers/watchdog/",
    "drivers/char/hw_random/",
    "fs/ext2/",
    "fs/ext4/",
    "fs/xfs/",
    "fs/btrfs/",
    "fs/fat/",
    "fs/nls/",
    "fs/jbd2/",
    "fs/mbcache",
    "fs/f2fs/",
    "fs/isofs/",
    "fs/udf/",
    "fs/efivarfs/",
    "fs/configfs/",
    "drivers/hv/hv_vmbus.ko",
    "drivers/mfd/mfd-core.ko",
    "drivers/leds/led-class-multicolor.ko",
    "drivers/platform/surface/aggregator/",
    "fs/crypto/",
    "fs/verity/",
    "lib/",
];

pub(crate) fn local(path: &str) -> bool {
    let path = path.split_once("/kernel/").map_or(path, |(_, tail)| tail);
    let path = path.strip_prefix("kernel/").unwrap_or(path);
    let name = path
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split(".ko")
        .next()
        .unwrap_or("")
        .replace('-', "_");
    !REMOTE.iter().any(|prefix| path.starts_with(prefix))
        && !REMOTE_LEAVES.contains(&name.as_str())
        && LOCAL.iter().any(|prefix| path.starts_with(prefix))
}

pub(crate) fn prefix(kernel: &str) -> Result<String> {
    need(
        !kernel.is_empty()
            && kernel.len() <= 128
            && kernel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b)),
        "kernel_unreviewed",
    )?;
    let prefix = format!("/usr/lib/modules/{kernel}/");
    need(
        publisher::catalog()
            .modules
            .keys()
            .any(|path| path.starts_with(&prefix)),
        "kernel_unreviewed",
    )?;
    Ok(prefix)
}

fn builtins(kernel: &str) -> Result<BTreeMap<String, String>> {
    let prefix = prefix(kernel)?;
    let lines = publisher::catalog()
        .builtins
        .get(&format!("{prefix}modules.builtin"))
        .ok_or_else(|| refuse("kernel_unreviewed"))?;
    Ok(lines
        .iter()
        .filter(|path| local(path))
        .map(|path| {
            let name = path
                .rsplit('/')
                .next()
                .unwrap_or("")
                .trim_end_matches(".ko")
                .replace('-', "_");
            (name, path.clone())
        })
        .collect())
}

pub(crate) fn selected<'a>(
    kernel: &str,
    paths: impl Iterator<Item = &'a str>,
) -> Result<BTreeMap<String, &'static Module>> {
    let prefix = prefix(kernel)?;
    let mut result = BTreeMap::new();
    for path in paths {
        let full = format!("/{path}");
        if !full.starts_with(&prefix) || !full.contains(".ko") {
            continue;
        }
        let module = publisher::catalog()
            .modules
            .get(&full)
            .ok_or_else(|| refuse("archive_module_unreviewed"))?;
        need(
            local(&full) && module.vermagic.split_ascii_whitespace().next() == Some(kernel),
            "archive_network_role",
        )?;
        need(
            result.insert(module.name.clone(), module).is_none(),
            "archive_module_unreviewed",
        )?;
    }
    Ok(result)
}

fn resolve(
    target: &str,
    modules: &BTreeMap<String, &Module>,
    builtins: &BTreeMap<String, String>,
) -> Result<Option<String>> {
    let normalized = target.replace('-', "_");
    if builtins.contains_key(&normalized) {
        return Ok(None);
    }
    if modules.contains_key(&normalized) {
        return Ok(Some(normalized));
    }
    let aliases: Vec<_> = modules
        .values()
        .filter(|module| module.aliases.iter().any(|alias| alias == target))
        .collect();
    need(aliases.len() == 1, "archive_module_dependency")?;
    Ok(Some(aliases[0].name.clone()))
}

pub(crate) fn closure<'a>(
    kernel: &str,
    mut modules: BTreeMap<String, &'a Module>,
) -> Result<BTreeMap<String, &'a Module>> {
    let prefix = prefix(kernel)?;
    let builtin = builtins(kernel)?;
    let catalog: BTreeMap<_, _> = publisher::catalog()
        .modules
        .values()
        .filter(|module| module.path.starts_with(&prefix))
        .map(|module| (module.name.clone(), module))
        .collect();
    let mut pending: Vec<_> = modules.keys().cloned().collect();
    while let Some(name) = pending.pop() {
        let module = modules[&name];
        let targets = module.depends.iter().map(String::as_str).chain(
            module
                .softdeps
                .iter()
                .flat_map(|value| value.split_ascii_whitespace())
                .filter(|target| !matches!(*target, "pre:" | "post:")),
        );
        for target in targets {
            if let Some(name) = resolve(target, &catalog, &builtin)? {
                if modules.contains_key(&name) {
                    continue;
                }
                let module = catalog[&name];
                need(local(&module.path), "archive_network_role")?;
                need(modules.len() < 4096, "archive_module_dependency")?;
                modules.insert(name.clone(), module);
                pending.push(name);
            }
        }
    }
    acyclic(&modules)?;
    Ok(modules)
}

pub(crate) fn indices(
    kernel: &str,
    modules: &BTreeMap<String, &Module>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    acyclic(modules)?;
    let builtin = builtins(kernel)?;
    let prefix = prefix(kernel)?;
    let relative = |path: &str| path.strip_prefix(&prefix).unwrap_or(path).to_owned();
    let mut dep = Vec::new();
    let mut aliases = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    let mut softdeps = BTreeSet::new();
    for (name, module) in modules {
        let dependencies: Vec<_> = dependency_order(module, modules, &builtin)?
            .iter()
            .map(|dependency| relative(&modules[dependency].path))
            .collect();
        dep.push(format!(
            "{}:{}{}\n",
            relative(&module.path),
            if dependencies.is_empty() { "" } else { " " },
            dependencies.join(" ")
        ));
        for alias in &module.aliases {
            need(
                !alias.is_empty() && alias.bytes().all(|b| b.is_ascii_graphic()),
                "archive_module_alias",
            )?;
            aliases.insert(format!("alias {alias} {name}\n"));
        }
        for symbol in &module.exports {
            need(
                symbol
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "archive_module_alias",
            )?;
            symbols.insert(format!("alias symbol:{symbol} {name}\n"));
        }
        for value in &module.softdeps {
            for target in value
                .split_ascii_whitespace()
                .filter(|target| !matches!(*target, "pre:" | "post:"))
            {
                resolve(target, modules, &builtin)?;
            }
            softdeps.insert(format!("softdep {name} {value}\n"));
        }
    }
    dep.sort();
    let mut result = BTreeMap::new();
    result.insert("modules.dep".into(), dep.concat().into_bytes());
    result.insert(
        "modules.alias".into(),
        aliases.into_iter().collect::<String>().into_bytes(),
    );
    result.insert(
        "modules.symbols".into(),
        symbols.into_iter().collect::<String>().into_bytes(),
    );
    result.insert(
        "modules.softdep".into(),
        softdeps.into_iter().collect::<String>().into_bytes(),
    );
    result.insert(
        "modules.builtin".into(),
        builtin
            .values()
            .map(|path| format!("{path}\n"))
            .collect::<String>()
            .into_bytes(),
    );
    result.insert(
        "modules.order".into(),
        modules
            .values()
            .map(|module| format!("{}\n", relative(&module.path)))
            .collect::<String>()
            .into_bytes(),
    );
    binary_indices(&mut result, modules, &builtin)?;
    Ok(result)
}

fn dependency_order(
    module: &Module,
    modules: &BTreeMap<String, &Module>,
    builtins: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    fn walk(
        name: &str,
        modules: &BTreeMap<String, &Module>,
        builtins: &BTreeMap<String, String>,
        done: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) -> Result<()> {
        let normalized = name.replace('-', "_");
        let name = normalized.as_str();
        if !modules.contains_key(name) {
            return need(builtins.contains_key(name), "archive_module_dependency");
        }
        if !done.insert(name.to_owned()) {
            return Ok(());
        }
        for dependency in &modules[name].depends {
            walk(dependency, modules, builtins, done, order)?;
        }
        order.push(name.to_owned());
        Ok(())
    }
    let mut order = Vec::new();
    let mut done = BTreeSet::new();
    for dependency in &module.depends {
        walk(dependency, modules, builtins, &mut done, &mut order)?;
    }
    order.reverse();
    Ok(order)
}

fn acyclic(modules: &BTreeMap<String, &Module>) -> Result<()> {
    fn visit<'a>(
        name: &'a str,
        modules: &'a BTreeMap<String, &Module>,
        active: &mut BTreeSet<&'a str>,
        done: &mut BTreeSet<&'a str>,
    ) -> Result<()> {
        if done.contains(name) {
            return Ok(());
        }
        need(
            active.len() < 256 && active.insert(name),
            "archive_module_cycle",
        )?;
        for dependency in &modules[name].depends {
            if let Some((name, _)) = modules.get_key_value(&dependency.replace('-', "_")) {
                visit(name, modules, active, done)?;
            }
        }
        active.remove(name);
        done.insert(name);
        Ok(())
    }
    let mut done = BTreeSet::new();
    for name in modules.keys() {
        visit(name, modules, &mut BTreeSet::new(), &mut done)?;
    }
    Ok(())
}

fn binary_indices(
    result: &mut BTreeMap<String, Vec<u8>>,
    modules: &BTreeMap<String, &Module>,
    builtin: &BTreeMap<String, String>,
) -> Result<()> {
    let mut values = BTreeMap::<String, Vec<(u32, String)>>::new();
    let dep =
        std::str::from_utf8(&result["modules.dep"]).map_err(|_| refuse("archive_module_index"))?;
    for (name, module) in modules {
        let path = module
            .path
            .split_once("/kernel/")
            .map(|(_, path)| format!("kernel/{path}"))
            .ok_or_else(|| refuse("archive_module_index"))?;
        let line = dep
            .lines()
            .find(|line| line.starts_with(&format!("{path}:")))
            .ok_or_else(|| refuse("archive_module_index"))?;
        values.insert(name.clone(), vec![(0, line.into())]);
    }
    result.insert("modules.dep.bin".into(), index::encode(&values)?);
    for text in ["modules.alias", "modules.symbols"] {
        values.clear();
        let body =
            std::str::from_utf8(&result[text]).map_err(|_| refuse("archive_module_index"))?;
        for (priority, line) in body.lines().enumerate() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            need(
                fields.len() == 3 && fields[0] == "alias",
                "archive_module_index",
            )?;
            values
                .entry(fields[1].into())
                .or_default()
                .push((priority as u32, fields[2].into()));
        }
        result.insert(format!("{text}.bin"), index::encode(&values)?);
    }
    values = builtin
        .keys()
        .map(|name| (name.clone(), vec![(0, String::new())]))
        .collect();
    result.insert("modules.builtin.bin".into(), index::encode(&values)?);
    result.insert(
        "modules.builtin.alias.bin".into(),
        index::encode(&BTreeMap::new())?,
    );
    Ok(())
}

#[cfg(test)]
#[path = "tests/module_tests.rs"]
mod tests;
