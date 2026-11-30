//! A fixed subprotocol. No shell, ambient options, mutable pins or user roots.
use super::{
    authority::Authority, engine, error, host, io, need, owner::Owner, store::Store, Result,
};
use crate::debian13::{
    command::{json, Output},
    sources::digest,
};
use std::collections::BTreeMap;

pub(super) struct Options<'a> {
    pub action: &'a str,
    pub values: BTreeMap<&'a str, &'a str>,
}
impl<'a> Options<'a> {
    pub(super) fn parse(arguments: &'a [String]) -> Result<Self> {
        let action = arguments
            .first()
            .ok_or_else(|| error("arguments"))?
            .as_str();
        need(
            [
                "select",
                "detect",
                "preflight",
                "apply",
                "verify",
                "rollback",
                "uninstall",
                "kernel-hook",
                "kernel-preflight",
                "prepare-cloud",
                "restore-cloud",
                "prepare-classic",
                "restore-classic",
            ]
            .contains(&action),
            "arguments",
        )?;
        let mut values = BTreeMap::new();
        for pair in arguments[1..].chunks(2) {
            need(
                pair.len() == 2 && values.insert(pair[0].as_str(), pair[1].as_str()).is_none(),
                "arguments",
            )?;
        }
        for key in values.keys() {
            let allowed = match *key {
                "--program" => true,
                "--backend" => action == "select",
                "--release-root" => matches!(action, "apply" | "preflight"),
                "--boot" | "--kernel" | "--image" => action == "verify",
                "--transaction-fd" | "--held-fds" | "--token" => {
                    matches!(action, "apply" | "rollback" | "uninstall")
                }
                _ => false,
            };
            need(allowed, "arguments")?;
        }
        if action != "select" {
            need(values.contains_key("--program"), "arguments")?;
        }
        if matches!(action, "apply" | "preflight") {
            need(values.contains_key("--release-root"), "arguments")?;
        }
        if let Some(boot) = values.get("--boot") {
            need(matches!(*boot, "true" | "false"), "arguments")?;
        }
        Ok(Self { action, values })
    }
    fn authority(&self, store: &Store) -> Result<Authority> {
        let transaction = self
            .values
            .get("--transaction-fd")
            .map(|value| value.parse::<i32>().map_err(|_| error("arguments")))
            .transpose()?;
        let held = self
            .values
            .get("--held-fds")
            .map(|value| {
                value
                    .split(',')
                    .map(|value| value.parse::<i32>().map_err(|_| error("arguments")))
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();
        Authority::acquire(
            &store.root,
            transaction,
            &held,
            self.values.get("--token").copied(),
        )
    }
}
fn os_release() -> Result<Option<String>> {
    for path in ["/etc/os-release", "/usr/lib/os-release"] {
        match std::fs::read(path) {
            Ok(raw) => {
                return std::str::from_utf8(&raw)
                    .map(|text| Some(text.to_owned()))
                    .map_err(|_| error("distribution_unreviewed"));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(error("distribution_unreviewed")),
        }
    }
    Ok(None)
}

fn selected() -> Result<bool> {
    let Some(text) = os_release()? else {
        return Ok(false);
    };
    let mut values = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| error("distribution_unreviewed"))?;
        need(
            values.insert(key, value.trim_matches('"')).is_none(),
            "distribution_unreviewed",
        )?;
    }
    if values.get("ID") != Some(&"debian") || values.get("VERSION_ID") != Some(&"13") {
        return Ok(false);
    }
    need(std::env::consts::ARCH == "x86_64", "unsupported_platform")?;
    Ok(true)
}
fn detect(program: &[u8]) -> Result<serde_json::Value> {
    let host = host::qualify(program, false)?;
    let store = Store::system()?;
    let inputs = host::inputs(&store, &host.receipt.kernel)?;
    let root = io(std::fs::metadata("/"), "local_root_unproved")?;
    use std::os::unix::fs::MetadataExt;
    Ok(
        serde_json::json!({"class":"local_provable","boot_profile":crate::debian13::PROFILE,
        "config_sha256":digest(&io(serde_json::to_vec(&inputs),"policy_encoding")?),
        "root_source_sha256":digest(format!("{}:{}",root.dev(),root.ino()).as_bytes())}),
    )
}

pub(super) fn run(arguments: &[String]) -> Result<Output> {
    let options = Options::parse(arguments)?;
    need(
        unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0,
        "root_required",
    )?;
    if options.action == "select" {
        let selected = selected()?;
        if selected {
            need(
                options
                    .values
                    .get("--backend")
                    .is_none_or(|backend| *backend == "classic"),
                "policy_backend",
            )?;
        }
        return json(
            &serde_json::json!({"boot_profile":if selected {Some(crate::debian13::PROFILE)} else {None}}),
        );
    }
    need(selected()?, "distribution_unreviewed")?;
    let store = Store::system()?;
    let program = store
        .read(options.values["--program"], 32 << 20, Some(0o755))?
        .bytes;
    crate::debian13::archive::elf::executable(&program)?;
    match options.action {
        "detect" => json(&detect(&program)?),
        "preflight" => json(&engine::preflight(
            &program,
            options.values["--release-root"],
        )?),
        "verify" => {
            let store = Store::system()?;
            let owner = Owner::load(&store)?.ok_or_else(|| error("policy_owner_missing"))?;
            need(
                options
                    .values
                    .get("--kernel")
                    .is_none_or(|kernel| *kernel == owner.kernel)
                    && options
                        .values
                        .get("--image")
                        .is_none_or(|path| *path == format!("/boot/initrd.img-{}", owner.kernel)),
                "policy_image_locator",
            )?;
            json(&engine::verify(
                &program,
                options.values.get("--boot") == Some(&"true"),
            )?)
        }
        "apply" | "uninstall" | "rollback" => {
            let store = Store::system()?;
            let authority = options.authority(&store)?;
            let value = if options.action == "apply" {
                engine::apply(
                    &store,
                    &authority,
                    &program,
                    options.values["--release-root"],
                )?
            } else {
                engine::inverse(&store, &authority, &program, options.action == "rollback")?
            };
            json(&value)
        }
        _ => Err(preparation_error(options.action)),
    }
}

pub(super) fn preparation_error(action: &str) -> super::super::error::Error {
    match action {
        "prepare-cloud" | "restore-cloud" => error("policy_cloud_preparation_forbidden"),
        "prepare-classic" | "restore-classic" => error("policy_classic_preparation_unsupported"),
        _ => error("policy_explicit_inverse_required"),
    }
}
