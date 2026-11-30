//! Host half of the carrier policy command. It never sets permissive mode.
use super::{
    decide, firewalld_remains_argv, parse_modules, review, Action, Facts, PolicyRequest, Verdict,
    MODULE, PRIORITY, SOURCE,
};
use crate::carrier::{self, system};
use crate::{Error, Result};
use std::{
    fs,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
};

const SEMODULE: &str = "/usr/sbin/semodule";
const RESTORECON: &str = "/usr/sbin/restorecon";
const CIL_PATH: &str = "/usr/lib/aegis/aegis_client.cil";
const DOMAIN: &str = "system_u:system_r:aegis_client_t:s0";

const LABELS: &[(&str, bool)] = &[
    ("/usr/local/bin/aegis-client", false),
    ("/usr/local/lib/aegis", true),
    ("/var/lib/aegis-client", true),
    ("/etc/aegis/client", true),
];

/// File contexts the removed module owned. A missing path is skipped: identity,
/// the log and carrier memory need not exist on the first policy install, and
/// a retry after a partial removal must not fail because one of them is gone.
const REMOVE_LABELS: &[(&str, bool)] = &[
    ("/usr/local/bin/aegis-client", false),
    ("/usr/local/lib/aegis", true),
    ("/var/lib/aegis-client", true),
    ("/var/lib/aegis-install/client/carrier-memory", true),
    ("/etc/aegis/client", true),
    ("/var/lib/aegis-identity", true),
    ("/var/log/aegis-client", true),
];

pub fn firewalld_remains(args: &[String]) -> Result<()> {
    firewalld_remains_argv(args)
}

pub fn apply(args: &[String]) -> Result<()> {
    let request = super::parse(args)?;
    let helper = system::inspect_helper(Path::new(carrier::HELPER), 0, 0)?;
    system::require_self(&helper)?;
    if !system::rpm_lock_held()? {
        return Err(Error::Lock);
    }
    enforcing_now()?;
    read_packaged_cil()?;
    review(SOURCE)?;
    let record = system::current_record()?;
    let modules = loaded_modules()?;
    let running = domain_running()?;
    let mut borrowed: Vec<(u32, &str)> = Vec::with_capacity(modules.len());
    for row in &modules {
        borrowed.push((row.0, row.1.as_str()));
    }
    let verdict = decide(&Facts {
        action: request.action,
        count: request.count,
        phase: record.phase,
        same_package: same_package(&record, &request),
        enforcing: true,
        domain_running: running,
        cil_matches: true,
        modules: &borrowed,
    })?;
    commit(&request, verdict)?;
    println!(
        "aegis_client_policy verdict={} module={MODULE} priority={PRIORITY}",
        verdict_name(verdict)
    );
    Ok(())
}

fn commit(request: &PolicyRequest, verdict: Verdict) -> Result<()> {
    if PRIORITY != 400 {
        return Err(Error::Format);
    }
    match (request.action, verdict) {
        (Action::Install, Verdict::Install) => {
            tool(SEMODULE, &["--priority", "400", "--install", CIL_PATH])?;
            label_paths()?;
            require_loaded(true)
        }
        (Action::Install, Verdict::Keep) => {
            label_paths()?;
            require_loaded(true)
        }
        (Action::Remove, Verdict::Remove) => {
            tool(SEMODULE, &["--priority", "400", "--remove", MODULE])?;
            require_loaded(false)?;
            restore_removed_labels()
        }
        (Action::Remove, Verdict::Absent) => restore_removed_labels(),
        (Action::Remove, Verdict::Keep) => Ok(()),
        _ => Err(Error::Ownership),
    }
}

fn same_package(record: &carrier::Record, request: &PolicyRequest) -> bool {
    record.name == request.package.name
        && record.epoch == request.package.epoch
        && record.version == request.package.version
        && record.release == request.package.release
        && record.arch == request.package.arch
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Install => "install",
        Verdict::Keep => "keep",
        Verdict::Remove => "remove",
        Verdict::Absent => "absent",
    }
}

fn enforcing_now() -> Result<()> {
    let path = Path::new("/sys/fs/selinux/enforce");
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Selinux)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Error::Selinux);
    }
    let text = fs::read_to_string(path).map_err(|_| Error::Selinux)?;
    if text == "1\n" || text == "1" {
        Ok(())
    } else {
        Err(Error::Selinux)
    }
}

fn read_packaged_cil() -> Result<()> {
    let meta = fs::symlink_metadata(CIL_PATH)?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || meta.uid() != 0
        || meta.gid() != 0
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
        || meta.len() > 65536
    {
        return Err(Error::Ownership);
    }
    let bytes = fs::read(CIL_PATH)?;
    if bytes.len() as u64 != meta.len() || bytes != SOURCE.as_bytes() {
        return Err(Error::Digest);
    }
    Ok(())
}

fn loaded_modules() -> Result<Vec<(u32, String)>> {
    let output = tool(SEMODULE, &["--list-modules=full"])?;
    let text = String::from_utf8(output.stdout).map_err(|_| Error::Format)?;
    parse_modules(&text)
}

fn require_loaded(present: bool) -> Result<()> {
    let modules = loaded_modules()?;
    let mut found: Option<u32> = None;
    for row in &modules {
        if row.1.as_str() != MODULE {
            continue;
        }
        if found.is_some() {
            return Err(Error::Selinux);
        }
        found = Some(row.0);
    }
    let ok = if present {
        found == Some(PRIORITY)
    } else {
        found.is_none()
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Selinux)
    }
}

fn label_paths() -> Result<()> {
    for (path, directory) in LABELS {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(Error::Ownership);
        }
        let kind_ok = if *directory {
            meta.is_dir()
        } else {
            meta.is_file()
        };
        if !kind_ok || meta.uid() != 0 {
            return Err(Error::Ownership);
        }
        relabel(path, false)?;
    }
    Ok(())
}

fn restore_removed_labels() -> Result<()> {
    for (path, directory) in REMOVE_LABELS {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(Error::Io),
        };
        if meta.file_type().is_symlink() {
            return Err(Error::Ownership);
        }
        let kind_ok = if *directory {
            meta.is_dir()
        } else {
            meta.is_file()
        };
        if !kind_ok || meta.uid() != 0 {
            return Err(Error::Ownership);
        }
        // Directory filecons cover `.*` children. Restore those only after the
        // module is gone, so the removed type is not left on a descendant.
        relabel(path, *directory)?;
    }
    Ok(())
}

/// Alma's restorecon is a one-step link to setfiles. Follow only that link,
/// and invoke the regular file under the restorecon name so the same argv
/// selects restorecon's behavior. `-R` is restorecon's own recursion; it is
/// not a walk performed by this process.
fn relabel(path: &str, recursive: bool) -> Result<()> {
    let mut command = labeling_command()?;
    command.arg("-F");
    if recursive {
        command.arg("-R");
    }
    let output = command
        .arg(path)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|_| Error::Tool)?;
    if output.stdout.len() > (1 << 20) || output.stderr.len() > (1 << 20) {
        return Err(Error::Limit);
    }
    if output.status.success() {
        Ok(())
    } else {
        Err(Error::Tool)
    }
}

fn labeling_command() -> Result<Command> {
    let link = Path::new(RESTORECON);
    let meta = fs::symlink_metadata(link)?;
    if meta.file_type().is_symlink() {
        if fs::read_link(link).map_err(|_| Error::Ownership)? != Path::new("setfiles") {
            return Err(Error::Ownership);
        }
        let real = Path::new("/usr/sbin/setfiles");
        regular_root_tool(real)?;
        let mut command = Command::new(real);
        command.arg0("restorecon");
        return Ok(command);
    }
    regular_root_tool(link)?;
    Ok(Command::new(link))
}

fn regular_root_tool(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || meta.uid() != 0
        || meta.gid() != 0
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o111 == 0
    {
        return Err(Error::Ownership);
    }
    Ok(())
}

fn domain_running() -> Result<bool> {
    let mut seen = 0u32;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        seen = seen.checked_add(1).ok_or(Error::Limit)?;
        if seen > 100_000 {
            return Err(Error::Limit);
        }
        let path = entry.path().join("attr/current");
        let bytes = match fs::read(&path) {
            Ok(bytes) if bytes.len() <= 128 => bytes,
            Ok(_) => return Err(Error::Limit),
            Err(_) => continue,
        };
        let text = String::from_utf8_lossy(&bytes);
        if text.trim_end_matches('\0').trim() == DOMAIN {
            return Ok(true);
        }
    }
    Ok(false)
}

fn tool(path: &str, args: &[&str]) -> Result<std::process::Output> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || meta.uid() != 0
        || meta.gid() != 0
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o111 == 0
    {
        return Err(Error::Ownership);
    }
    let output = Command::new(path)
        .args(args)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|_| Error::Tool)?;
    if output.stdout.len() > (1 << 20) || output.stderr.len() > (1 << 20) {
        return Err(Error::Limit);
    }
    if output.status.success() {
        Ok(output)
    } else {
        Err(Error::Tool)
    }
}
