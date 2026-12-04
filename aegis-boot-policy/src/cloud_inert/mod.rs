//! Conservative cloud-init residue proof. No unit name or unit digest grants admission.
//!
//! A successful receipt proves the observed stage only. Installer admission also
//! needs an authenticated recurring switch-root barrier and a changed normal boot.

pub mod boot;
#[cfg(any(target_os = "linux", test))]
mod config;
#[cfg(target_os = "linux")]
mod factory;
#[cfg(target_os = "linux")]
mod frozen;
#[cfg(target_os = "linux")]
mod gate;
#[cfg(target_os = "linux")]
mod host_boot;
#[cfg(any(target_os = "linux", test))]
mod mounts;
#[cfg(target_os = "linux")]
mod owned_boot;
#[cfg(any(target_os = "linux", test))]
mod packages;
#[cfg(any(target_os = "linux", test))]
mod unit;

#[cfg(target_os = "linux")]
mod collect;
mod command;
pub use command::run;
pub use command::{execute, Output};
#[cfg(test)]
mod parser_tests;
#[cfg(all(test, target_os = "linux"))]
mod tests;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const SCHEMA: &str = "aegis_cloud_inert_v1";
pub const PACKAGES: [&str; 2] = ["cloud-init", "cloud-init-base"];
pub(crate) type Result<T> = std::result::Result<T, &'static str>;

pub(crate) fn need(value: bool, reason: &'static str) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(reason)
    }
}

#[cfg(target_os = "linux")]
fn decode<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
    let value = crate::runtime::unique_owner_json(raw).map_err(|_| "json_schema")?;
    serde_json::from_value(value).map_err(|_| "json_schema")
}

pub(crate) fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

/// Contents of config, seed, command lines and unit descriptions are never returned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub schema: String,
    pub stage: String,
    pub package_states: BTreeMap<String, String>,
    pub absent_paths: Vec<String>,
    pub fragments: BTreeMap<String, String>,
    pub configuration: BTreeMap<String, String>,
    pub closed_units: BTreeMap<String, BTreeMap<String, String>>,
    pub blocked_dependency_roots: Vec<String>,
    pub graph_sha256: String,
    pub generation_sha256: String,
    pub source_sha256: String,
    pub rechecked: bool,
    pub recurring_barrier: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub proven_inert: bool,
    pub evidence: Evidence,
}

impl Evidence {
    fn new(stage: &str) -> Self {
        Self {
            schema: SCHEMA.into(),
            stage: stage.into(),
            package_states: BTreeMap::new(),
            absent_paths: Vec::new(),
            fragments: BTreeMap::new(),
            configuration: BTreeMap::new(),
            closed_units: BTreeMap::new(),
            blocked_dependency_roots: Vec::new(),
            graph_sha256: String::new(),
            generation_sha256: String::new(),
            source_sha256: source_digest(),
            rechecked: false,
            recurring_barrier: false,
            reason: "incomplete".into(),
        }
    }
}

fn source_digest() -> String {
    let mut bytes = Vec::new();
    for raw in [
        include_bytes!("mod.rs").as_slice(),
        include_bytes!("packages.rs").as_slice(),
        include_bytes!("unit.rs").as_slice(),
        include_bytes!("collect.rs").as_slice(),
        include_bytes!("command.rs").as_slice(),
        include_bytes!("mounts.rs").as_slice(),
        include_bytes!("config.rs").as_slice(),
        include_bytes!("boot.rs").as_slice(),
        include_bytes!("frozen.rs").as_slice(),
        include_bytes!("gate.rs").as_slice(),
        include_bytes!("factory.rs").as_slice(),
        include_bytes!("host_boot.rs").as_slice(),
        include_bytes!("owned_boot.rs").as_slice(),
        include_bytes!("../debian13/archive/elf.rs").as_slice(),
        include_bytes!("../debian13/process.rs").as_slice(),
        include_bytes!("../lexical.rs").as_slice(),
        include_bytes!("../debian13/reader.rs").as_slice(),
        include_bytes!("../files.rs").as_slice(),
        include_bytes!("../actors.rs").as_slice(),
        include_bytes!("../runtime/owner.rs").as_slice(),
        include_bytes!("../runtime/mod.rs").as_slice(),
    ] {
        bytes.extend_from_slice(&(raw.len() as u64).to_be_bytes());
        bytes.extend_from_slice(raw);
    }
    digest(&bytes)
}

/// A positive observation is not a recurring boot admission. In particular no
/// caller may turn this receipt's `recurring_barrier=false` into a boot proof.
#[cfg(target_os = "linux")]
fn observed(mut evidence: Evidence, result: Result<()>) -> Receipt {
    let proven_inert = result.is_ok() && evidence.rechecked;
    evidence.reason = match result {
        Ok(())
            if proven_inert
                && evidence.fragments.is_empty()
                && evidence.configuration.is_empty()
                && evidence.blocked_dependency_roots.is_empty() =>
        {
            "structurally_absent"
        }
        Ok(()) if proven_inert => "structurally_inert",
        Ok(()) => "incomplete",
        Err(reason) => reason,
    }
    .into();
    Receipt {
        proven_inert,
        evidence,
    }
}

/// Root-owned host files and effective PID1 state, both revalidated.
#[cfg(target_os = "linux")]
pub fn inspect_host() -> Receipt {
    let mut evidence = Evidence::new("host");
    let result = collect::host(&mut evidence);
    observed(evidence, result)
}

/// File-only proof of the fixed mounted root; it never executes that root's code.
#[cfg(target_os = "linux")]
pub fn inspect_mounted(classic: bool) -> Receipt {
    let mut evidence = Evidence::new("mounted_root");
    let result = collect::mounted(&mut evidence, if classic { "/root" } else { "/sysroot" });
    observed(evidence, result)
}

#[cfg(not(target_os = "linux"))]
pub fn inspect_host() -> Receipt {
    let mut evidence = Evidence::new("host");
    evidence.reason = "linux_required".into();
    Receipt {
        proven_inert: false,
        evidence,
    }
}
