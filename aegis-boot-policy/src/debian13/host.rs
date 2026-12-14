//! Доказательства хоста получаются reader, не принимаются из JSON пользователя.
use super::error::{need, refuse, Result};
use super::publisher::{self, FilePin};
use super::reader::Reader;
use super::sources::digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

pub const PROTOCOL: &str = super::command::PROTOCOL;

#[derive(Debug, Clone)]
struct Package {
    status: String,
    architecture: String,
    version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema: String,
    pub profile: String,
    pub snapshot: String,
    pub program_sha256: String,
    pub boot_id: String,
    pub kernel: String,
    pub status: String,
    pub installed_acceptance: bool,
    pub source_files: usize,
    pub diagnostics: Vec<super::error::Error>,
}

pub(crate) struct Host {
    pub reader: Reader,
    prefix: String,
    packages: BTreeMap<(String, String), Package>,
    lists: BTreeMap<String, BTreeSet<String>>,
    bodies: BTreeMap<String, Arc<[u8]>>,
    pub receipt: Receipt,
}

impl Host {
    pub(crate) fn open(prefix: &str, program_sha256: String) -> Result<Self> {
        need(
            unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0,
            "root_required",
        )?;
        need(std::env::consts::ARCH == "x86_64", "unsupported_platform")?;
        need(matches!(prefix, "" | "/root"), "reader_path")?;
        let mut host = Self {
            reader: if prefix == "/root" {
                Reader::boot()?
            } else {
                Reader::system()?
            },
            prefix: prefix.into(),
            packages: BTreeMap::new(),
            lists: BTreeMap::new(),
            bodies: BTreeMap::new(),
            receipt: Receipt {
                schema: PROTOCOL.into(),
                profile: super::PROFILE.into(),
                snapshot: publisher::catalog().snapshot.clone(),
                program_sha256,
                boot_id: boot_id()?,
                kernel: kernel()?,
                status: "unproved".into(),
                installed_acceptance: false,
                source_files: 0,
                diagnostics: Vec::new(),
            },
        };
        host.distribution()?;
        let status = host.read("/var/lib/dpkg/status", 16 << 20, 0o644)?;
        host.packages = packages(&status)?;
        Ok(host)
    }

    #[cfg(test)]
    pub(super) fn fixture(path: &std::path::Path, status: &[u8]) -> Self {
        Self {
            reader: Reader::fixture(path),
            prefix: String::new(),
            packages: packages(status).unwrap(),
            lists: BTreeMap::new(),
            bodies: BTreeMap::new(),
            receipt: Receipt {
                schema: PROTOCOL.into(),
                profile: super::PROFILE.into(),
                snapshot: super::SNAPSHOT.into(),
                program_sha256: "a".repeat(64),
                boot_id: boot_id().unwrap(),
                kernel: "6.12.107+deb13-cloud-amd64".into(),
                status: "unproved".into(),
                installed_acceptance: false,
                source_files: 0,
                diagnostics: Vec::new(),
            },
        }
    }

    fn physical(&self, path: &str) -> String {
        format!("{}{path}", self.prefix)
    }

    pub(crate) fn names(&mut self, path: &str) -> Result<Option<Vec<String>>> {
        self.reader.names(&self.physical(path))
    }

    pub(crate) fn read_any(&mut self, path: &str, maximum: u64) -> Result<Vec<u8>> {
        self.reader
            .read_any_mode(&self.physical(path), maximum)
            .map(|pair| pair.0)
    }

    pub(crate) fn absent(&mut self, path: &str) -> Result<bool> {
        self.reader.absent(&self.physical(path))
    }

    pub(crate) fn read(&mut self, path: &str, maximum: u64, mode: u32) -> Result<Vec<u8>> {
        self.reader.read(&self.physical(path), maximum, mode)
    }

    fn distribution(&mut self) -> Result<()> {
        let path = if self.reader.absent(&self.physical("/etc/os-release"))? {
            "/usr/lib/os-release"
        } else {
            // os-release может быть только этим штатным алиасом либо обычным файлом.
            let actual = self.physical("/etc/os-release");
            match self.reader.read(&actual, 65536, 0o644) {
                Ok(raw) => {
                    return distribution(&raw);
                }
                Err(_) => {
                    let mut accepted = false;
                    for target in [b"../usr/lib/os-release".as_slice(), b"/usr/lib/os-release"] {
                        if self.reader.link(&actual, target).is_ok() {
                            accepted = true;
                            break;
                        }
                    }
                    need(accepted, "distribution_unreviewed")?;
                    "/usr/lib/os-release"
                }
            }
        };
        distribution(&self.read(path, 65536, 0o644)?)
    }

    fn package(&self, name: &str) -> Result<&Package> {
        let pin = publisher::catalog()
            .packages
            .get(name)
            .ok_or_else(|| refuse("package_unreviewed"))?;
        let actual = self
            .packages
            .get(&(name.into(), pin.architecture.clone()))
            .ok_or_else(|| refuse("package_unreviewed"))?;
        need(
            actual.status == "install ok installed"
                && super::libc_editions::version_allowed(
                    pin,
                    &actual.version,
                    &actual.architecture,
                )
                && actual.architecture == pin.architecture,
            "package_unreviewed",
        )?;
        Ok(actual)
    }

    fn ownership(&mut self, pin: &FilePin) -> Result<()> {
        self.package(&pin.package)?;
        if !self.lists.contains_key(&pin.package) {
            let architecture = publisher::catalog().packages[&pin.package]
                .architecture
                .clone();
            let candidates = [
                format!("/var/lib/dpkg/info/{}:{architecture}.list", pin.package),
                format!("/var/lib/dpkg/info/{}.list", pin.package),
            ];
            let mut found = None;
            for path in candidates {
                if !self.reader.absent(&self.physical(&path))? {
                    need(found.is_none(), "package_ownership")?;
                    let raw = self.read(&path, 8 << 20, 0o644)?;
                    let text =
                        std::str::from_utf8(&raw).map_err(|_| refuse("package_ownership"))?;
                    let mut names = BTreeSet::new();
                    for line in text.lines().filter(|line| *line != "/.") {
                        if line == "/" {
                            continue;
                        }
                        names.insert(publisher::canonical(line)?);
                    }
                    found = Some(names);
                }
            }
            self.lists.insert(
                pin.package.clone(),
                found.ok_or_else(|| refuse("package_ownership"))?,
            );
        }
        need(
            self.lists[&pin.package].contains(&pin.path),
            "package_ownership",
        )
    }

    pub(crate) fn source_pin(&self, logical: &str) -> Result<FilePin> {
        let pin = publisher::catalog()
            .files
            .get(logical)
            .ok_or_else(|| refuse("package_unreviewed"))?;
        if super::libc_editions::revised(&pin.package) {
            let actual = self.package(&pin.package)?;
            super::libc_editions::file(pin, &actual.version, &actual.architecture)
        } else {
            Ok(pin.clone())
        }
    }

    pub(crate) fn source(&mut self, logical: &str) -> Result<Arc<[u8]>> {
        let logical = publisher::canonical(logical)?;
        self.source_at(&logical, &mut BTreeSet::new())
    }

    fn source_at(&mut self, logical: &str, seen: &mut BTreeSet<String>) -> Result<Arc<[u8]>> {
        need(
            seen.len() < 32 && seen.insert(logical.into()),
            "reader_alias",
        )?;
        if let Some(bytes) = self.bodies.get(logical) {
            return Ok(bytes.clone());
        }
        let pin = self.source_pin(logical)?;
        self.ownership(&pin)?;
        if pin.kind == "link" {
            self.reader
                .link(&self.physical(logical), pin.target.as_bytes())?;
            let target = publisher::link_target(logical, &pin.target)?;
            let bytes = self.source_at(&target, seen)?;
            self.bodies.insert(logical.into(), bytes.clone());
            self.receipt.source_files = self.bodies.len();
            return Ok(bytes);
        }
        let group: Vec<_> = publisher::catalog()
            .files
            .values()
            .filter(|candidate| candidate.package == pin.package)
            .map(|candidate| self.source_pin(&candidate.path))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter(|candidate| {
                candidate.kind == "file"
                    && candidate.mode == pin.mode
                    && candidate.sha256 == pin.sha256
                    && candidate.size == pin.size
            })
            .map(|candidate| self.physical(&candidate.path))
            .collect();
        let bytes = self
            .reader
            .read_group(&group, &self.physical(logical), pin.size, pin.mode)?;
        need(
            bytes.len() as u64 == pin.size && digest(&bytes) == pin.sha256,
            "publisher_bytes_changed",
        )?;
        let bytes: Arc<[u8]> = bytes.into();
        self.bodies.insert(logical.into(), bytes.clone());
        self.receipt.source_files = self.bodies.len();
        Ok(bytes)
    }

    fn terminal(&mut self, logical: &str) -> Result<String> {
        let mut logical = publisher::canonical(logical)?;
        for _ in 0..32 {
            self.source(&logical)?;
            let pin = &publisher::catalog().files[&logical];
            if pin.kind == "file" {
                return Ok(logical);
            }
            logical = publisher::link_target(&logical, &pin.target)?;
        }
        Err(refuse("reader_alias"))
    }

    fn elf_sources(&mut self, path: &str, seen: &mut BTreeSet<String>) -> Result<()> {
        let path = self.terminal(path)?;
        if !seen.insert(path.clone()) {
            return Ok(());
        }
        need(seen.len() <= 128, "archive_dependency")?;
        let bytes = self.source(&path)?;
        let identity = super::archive::elf::identity(&bytes)?;
        let mut directories = vec![
            "/usr/lib/x86_64-linux-gnu".to_owned(),
            "/usr/lib/x86_64-linux-gnu/systemd".to_owned(),
            "/usr/lib".to_owned(),
        ];
        for search in identity.search {
            let origin = path.rsplit_once('/').map_or("/", |pair| pair.0);
            let expanded = search
                .replace("${ORIGIN}", origin)
                .replace("$ORIGIN", origin);
            need(
                expanded.starts_with('/') && !expanded.contains('$'),
                "archive_search_path",
            )?;
            let directory = publisher::link_target("/unused", &expanded)?;
            need(
                directory == "/usr/lib" || directory.starts_with("/usr/lib/"),
                "archive_search_path",
            )?;
            if !directories.contains(&directory) {
                directories.push(directory);
            }
        }
        for needed in identity.needed {
            let mut selected = None;
            for directory in &directories {
                let candidate = format!("{directory}/{needed}");
                if !self.reader.absent(&self.physical(&candidate))? {
                    need(
                        publisher::catalog().files.contains_key(&candidate),
                        "package_unreviewed",
                    )?;
                    let terminal = self.terminal(&candidate)?;
                    if let Some(before) = &selected {
                        need(before == &terminal, "archive_dependency_ambiguous")?;
                    }
                    selected = Some(terminal);
                }
            }
            self.elf_sources(&selected.ok_or_else(|| refuse("archive_dependency"))?, seen)?;
        }
        Ok(())
    }

    pub(crate) fn tool(&mut self, name: &str) -> Result<(File, File)> {
        need(self.prefix.is_empty(), "unsupported_platform")?;
        need(matches!(name, "zstd" | "systemctl"), "arguments")?;
        need(
            self.reader.absent("/etc/ld.so.preload")?,
            "unreviewed_loader_preload",
        )?;
        let executable = self.terminal(&format!("/usr/bin/{name}"))?;
        let loader = self.terminal("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")?;
        let mut seen = BTreeSet::new();
        self.elf_sources(&executable, &mut seen)?;
        self.elf_sources(&loader, &mut seen)?;
        let executable = self
            .reader
            .checked_file(&executable, publisher::catalog().files[&executable].mode)?;
        let loader = self
            .reader
            .checked_file(&loader, publisher::catalog().files[&loader].mode)?;
        self.reader.revalidate()?;
        Ok((loader, executable))
    }

    pub(crate) fn framework(&mut self) -> Result<()> {
        let paths: Vec<_> = publisher::catalog()
            .files
            .keys()
            .filter(|path| {
                path.starts_with("/usr/share/initramfs-tools/")
                    || path.starts_with("/etc/initramfs-tools/")
            })
            .cloned()
            .collect();
        for path in &paths {
            let pin = &publisher::catalog().files[path];
            // Необязательный пакет квалифицируется только если он установлен.
            if self.packages.keys().any(|(name, _)| name == &pin.package) {
                self.source(path)?;
            }
        }
        for directory in ["/etc/initramfs-tools", "/usr/share/initramfs-tools"] {
            self.framework_tree(directory, 0)?;
        }
        self.reader.revalidate()
    }

    pub(super) fn framework_tree(&mut self, directory: &str, depth: usize) -> Result<()> {
        need(depth < 12, "reader_directory_bound")?;
        let Some(names) = self
            .reader
            .names(&self.physical(directory))
            .map_err(|error| {
                if error.code == "reader_io" {
                    refuse("framework_inventory_unreviewed")
                } else {
                    error
                }
            })?
        else {
            return Ok(());
        };
        for name in names {
            let path = format!("{directory}/{name}");
            if publisher::catalog().files.contains_key(&path) {
                self.source(&path)?;
            } else if path == super::policy::BUILD_HOOK {
                super::policy::framework_hook(self)?;
            } else if super::policy::framework_quarantine(self, &path)? {
                // A killed inverse left its own recorded name here.
            } else if path == "/etc/initramfs-tools/modules" {
                // Generated by postinst, not a publisher payload. No requested
                // modules or arguments are admitted by this local-only profile.
                let raw = self.read(&path, 65536, 0o644)?;
                let text = std::str::from_utf8(&raw)
                    .map_err(|_| refuse("framework_modules_unreviewed"))?;
                need(
                    text.lines().all(|line| {
                        let line = line.trim();
                        line.is_empty() || line.starts_with('#')
                    }),
                    "framework_modules_unreviewed",
                )?;
            } else {
                // Only directories may lack a publisher file. ENOTDIR is a
                // refusal, never an empty inventory or an ignored local hook.
                self.framework_tree(&path, depth + 1)?;
            }
        }
        Ok(())
    }

    pub(crate) fn init_target(&mut self) -> Result<()> {
        let alias = self
            .reader
            .alias(&self.physical("/sbin"))?
            .ok_or_else(|| refuse("pid1_unproved"))?;
        need(
            matches!(alias.as_slice(), b"usr/sbin" | b"/usr/sbin"),
            "pid1_unproved",
        )?;
        need(
            self.terminal("/usr/sbin/init")? == "/usr/lib/systemd/systemd",
            "pid1_unproved",
        )?;
        self.elf_sources("/usr/lib/systemd/systemd", &mut BTreeSet::new())
    }

    pub(crate) fn kernel_sources(&mut self) -> Result<()> {
        let kernel = self.receipt.kernel.clone();
        super::modules::prefix(&kernel)?;
        self.source(&format!("/boot/vmlinuz-{kernel}"))?;
        self.source(&format!("/usr/lib/modules/{kernel}/modules.builtin"))?;
        Ok(())
    }

    pub(crate) fn cloud_absent(&mut self) -> Result<()> {
        need(
            !self.packages.iter().any(|((name, _), value)| {
                name == "cloud-init" && value.status != "purge ok not-installed"
            }),
            "cloud_init_present",
        )?;
        for path in super::cloud::ABSENT_PATHS
            .into_iter()
            .chain(["/etc/cloud", "/var/lib/cloud"])
        {
            need(
                self.reader.absent(&self.physical(path))?,
                "cloud_init_present",
            )?;
        }
        for directory in super::cloud::SCAN_ROOTS {
            let canonical = publisher::canonical(directory)?;
            self.cloud_tree(&canonical, 0)?;
        }
        self.reader.revalidate()
    }

    fn cloud_tree(&mut self, directory: &str, depth: usize) -> Result<()> {
        need(depth < 8, "reader_directory_bound")?;
        let Some(names) = self.reader.names(&self.physical(directory))? else {
            return Ok(());
        };
        for name in names {
            let lower = name.to_ascii_lowercase();
            need(
                !lower.contains("cloud-init")
                    && !lower.starts_with("cloud-config")
                    && !lower.starts_with("cloud-final")
                    && lower != "ds-identify"
                    && lower != "hook-hotplug",
                "cloud_init_present",
            )?;
            let path = format!("{directory}/{name}");
            if let Some(target) = self.reader.alias(&self.physical(&path))? {
                need(!cloud_marker(&target), "cloud_init_present")?;
                // Алиас каталога графа требует отдельного просмотренного профиля.
                need(
                    !name.ends_with(".wants")
                        && !name.ends_with(".requires")
                        && !name.ends_with(".upholds")
                        && !name.ends_with(".d"),
                    "cloud_inventory_unreviewed",
                )?;
                continue;
            }
            // Все подкаталоги графа проверяются. Произвольные файлы не исполняются.
            if name.ends_with(".wants")
                || name.ends_with(".requires")
                || name.ends_with(".upholds")
                || name.ends_with(".d")
            {
                self.cloud_tree(&path, depth + 1)?;
            } else {
                let (raw, _) = self.reader.read_any_mode(&self.physical(&path), 4 << 20)?;
                need(!cloud_marker(&raw), "cloud_init_present")?;
            }
        }
        Ok(())
    }

    pub(crate) fn before(&mut self, path: &str) -> Result<()> {
        let bytes = self.reader.read(path, 1 << 20, 0o600)?;
        let before: Receipt =
            serde_json::from_slice(&bytes).map_err(|_| refuse("reboot_evidence_required"))?;
        need(
            before.schema == PROTOCOL
                && before.profile == super::PROFILE
                && before.snapshot == self.receipt.snapshot
                && !before.installed_acceptance
                && before.status == "absence_prepared"
                && before.diagnostics.is_empty()
                && before.source_files > 0
                && before.kernel == self.receipt.kernel
                && before.program_sha256 == self.receipt.program_sha256
                && valid_boot_id(&before.boot_id)
                && before.boot_id != self.receipt.boot_id,
            "reboot_evidence_required",
        )
    }

    pub(crate) fn finish(&mut self) -> Result<()> {
        self.reader.revalidate()?;
        need(boot_id()? == self.receipt.boot_id, "boot_identity_changed")?;
        self.receipt.status = "sources_qualified".into();
        Ok(())
    }
}

fn cloud_marker(raw: &[u8]) -> bool {
    let lower: Vec<_> = raw.iter().map(u8::to_ascii_lowercase).collect();
    [
        b"cloud-init".as_slice(),
        b"cloudinit",
        b"cloud_init",
        b"ds-identify",
        b"hook-hotplug",
    ]
    .iter()
    .any(|marker| lower.windows(marker.len()).any(|part| part == *marker))
}

fn distribution(raw: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(raw).map_err(|_| refuse("distribution_unreviewed"))?;
    let mut id = None;
    let mut version = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("ID=") {
            need(
                id.replace(value.trim_matches('"')).is_none(),
                "distribution_unreviewed",
            )?;
        }
        if let Some(value) = line.strip_prefix("VERSION_ID=") {
            need(
                version.replace(value.trim_matches('"')).is_none(),
                "distribution_unreviewed",
            )?;
        }
    }
    need(
        id == Some("debian") && version == Some("13"),
        "distribution_unreviewed",
    )
}

fn packages(raw: &[u8]) -> Result<BTreeMap<(String, String), Package>> {
    let text = std::str::from_utf8(raw).map_err(|_| refuse("package_inventory"))?;
    let mut packages = BTreeMap::new();
    for paragraph in text.split("\n\n") {
        let mut fields = BTreeMap::new();
        for line in paragraph
            .lines()
            .filter(|line| !line.starts_with([' ', '\t']))
        {
            if let Some((key, value)) = line.split_once(": ") {
                if ["Package", "Version", "Architecture", "Status"].contains(&key) {
                    need(fields.insert(key, value).is_none(), "package_inventory")?;
                }
            }
        }
        if fields.is_empty() && paragraph.trim().is_empty() {
            continue;
        }
        need(
            fields.contains_key("Package") && fields.contains_key("Status"),
            "package_inventory",
        )?;
        if fields["Status"] == "purge ok not-installed" {
            need(!fields["Package"].is_empty(), "package_inventory")?;
            continue;
        }
        need(
            fields.contains_key("Architecture") && fields.contains_key("Version"),
            "package_inventory",
        )?;
        if let (Some(name), Some(architecture), Some(version), Some(status)) = (
            fields.get("Package"),
            fields.get("Architecture"),
            fields.get("Version"),
            fields.get("Status"),
        ) {
            need(
                !name.is_empty()
                    && name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)
                    }),
                "package_inventory",
            )?;
            let key = (name.to_string(), architecture.to_string());
            need(!packages.contains_key(&key), "package_inventory")?;
            packages.insert(
                key,
                Package {
                    status: status.to_string(),
                    architecture: architecture.to_string(),
                    version: version.to_string(),
                },
            );
        }
    }
    Ok(packages)
}

pub(crate) fn proc_read(path: &str, maximum: u64) -> Result<Vec<u8>> {
    need(
        matches!(
            path,
            "/proc/cmdline"
                | "/proc/sys/kernel/random/boot_id"
                | "/proc/self/mountinfo"
                | "/proc/net/route"
                | "/proc/net/ipv6_route"
                | "/proc/stat"
        ),
        "reader_path",
    )?;
    let mut file = File::open(path).map_err(|_| refuse("proc_unproved"))?;
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::fstatfs(file.as_raw_fd(), &mut filesystem) } == 0
            && filesystem.f_type as u64 == libc::PROC_SUPER_MAGIC as u64,
        "proc_unproved",
    )?;
    let meta = file.metadata().map_err(|_| refuse("proc_unproved"))?;
    need(
        meta.uid() == 0 && meta.gid() == 0 && meta.mode() & 0o022 == 0,
        "proc_unproved",
    )?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refuse("proc_unproved"))?;
    need(bytes.len() as u64 <= maximum, "proc_unproved")?;
    Ok(bytes)
}

pub(crate) fn valid_boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, b)| {
            if [8, 13, 18, 23].contains(&index) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        && value.bytes().any(|b| b != b'0' && b != b'-')
}

pub(crate) fn boot_id() -> Result<String> {
    let raw = proc_read("/proc/sys/kernel/random/boot_id", 128)?;
    let value = std::str::from_utf8(&raw)
        .map_err(|_| refuse("proc_unproved"))?
        .trim();
    need(valid_boot_id(value), "proc_unproved")?;
    Ok(value.to_owned())
}

pub(crate) fn kernel() -> Result<String> {
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    need(unsafe { libc::uname(&mut name) } == 0, "kernel_unreviewed")?;
    let value = unsafe { std::ffi::CStr::from_ptr(name.release.as_ptr()) }
        .to_str()
        .map_err(|_| refuse("kernel_unreviewed"))?;
    need(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b)),
        "kernel_unreviewed",
    )?;
    Ok(value.into())
}

#[cfg(test)]
#[path = "tests/host_tests.rs"]
mod tests;
