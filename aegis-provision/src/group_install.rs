//! `aegis-provision group install`: one run, N group servers.
//!
//! For every host, over SSH pinned by its host-key fingerprint:
//!   1. refuse a host that already has an AEGIS install;
//!   2. upload the server binary of the verified package and the owner's
//!      public record, check the binary's sha256 on the host, install it,
//!      create the `aegis-group` system user;
//!   3. run `aegis-server installer-group prepare`, which makes the server's
//!      keys there and prints its public facts;
//!   4. install and start the `aegis-group` systemd unit, open the port in
//!      the active firewall (ufw, firewalld or a bare nftables drop chain;
//!      none active: nothing touched, the report says so).
//!
//! Then, on the owner's machine, `group_devices::plan` signs both lists with
//! the owner key and makes the first invitations. Last, every prepared host
//! gets the CA files and both lists. The owner key never leaves this
//! machine: hosts receive the public record, signed lists and public CAs.
//!
//! Uploads go to a stage made by `mktemp -d` on the host; the binary runs
//! only from /opt after its sha256 is checked there. A host prepared but not
//! given the lists is reported apart and `group distribute` finishes it from
//! the saved files, without a reinstall.
//!
//! The SSH user is root or has passwordless sudo (`sudo -n`).
use crate::error::ProvisionError;
use crate::ssh::Session;
use crate::text::Lang;
use aegis_core::group_devices::{plan, InstallPlan, ServerFacts};
use aegis_core::owner_center::{OwnerCenter, OwnerPublic};
pub use script::Expect;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const BIN: &str = "/opt/aegis-group/bin/aegis-server";
const ETC: &str = "/etc/aegis-group";
const UNIT: &str = "aegis-group.service";
const STEP: Duration = Duration::from_secs(300);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct GroupError(pub String);

fn fail(what: impl std::fmt::Display) -> GroupError {
    GroupError(what.to_string())
}

impl From<ProvisionError> for GroupError {
    fn from(error: ProvisionError) -> Self {
        GroupError(error.to_string())
    }
}

/// One server in the hosts file (JSON: `{"servers": [ ... ]}`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostSpec {
    pub server_id: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    pub identity_file: PathBuf,
    /// The host key fingerprint (`SHA256:...`); required.
    pub fingerprint: String,
    /// TCP and QUIC listen address on the host.
    pub listen: SocketAddr,
    /// Address devices and neighbors dial; defaults to `listen`.
    #[serde(default)]
    pub advertise: Option<SocketAddr>,
    pub outer_name: String,
    pub inner_name: String,
}

fn default_port() -> u16 {
    22
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostsFile {
    pub servers: Vec<HostSpec>,
}

/// Where one host ended up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    Installed,
    /// Prepared and running, but without the lists: `group distribute`.
    InstalledWithoutLists,
    Failed,
}

#[derive(Clone, Debug, Serialize)]
pub struct HostOutcome {
    pub server_id: String,
    pub state: HostState,
    /// What was done to the firewall (`ufw`, `firewalld`,
    /// `nftables-runtime:<chains>`, `none`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What the run did.
pub struct GroupReport {
    pub hosts: Vec<HostOutcome>,
    pub prepared: Vec<ServerFacts>,
    pub plan: Option<InstallPlan>,
}

/// What every host receives after the install: public CA files and both
/// signed lists. Saved by the CLI so `group distribute` can resend them.
pub struct ListFiles {
    pub server_list: Vec<u8>,
    pub device_list: Vec<u8>,
    /// `(fleet-ca-<sha256>.pem, PEM)`.
    pub ca_files: Vec<(String, String)>,
}

impl ListFiles {
    pub fn of(plan: &InstallPlan) -> Self {
        Self {
            server_list: plan.server_list.clone(),
            device_list: plan.device_list.clone(),
            ca_files: plan.ca_files.clone(),
        }
    }

    /// The files as they go to an `--out` directory: the CA files first, the
    /// lists last.
    pub fn out_files(&self) -> Vec<crate::group_issued::OutFile> {
        let mut files: Vec<crate::group_issued::OutFile> = self
            .ca_files
            .iter()
            .map(|(name, pem)| (format!("ca/{name}"), pem.as_bytes().to_vec()))
            .collect();
        files.push(("server-list.json".into(), self.server_list.clone()));
        files.push(("device-list.json".into(), self.device_list.clone()));
        files
    }

    /// Each file 0600 and synced, then `ca/` and `dir` themselves.
    pub fn save(&self, dir: &Path) -> Result<(), GroupError> {
        crate::group_issued::write_files(dir, &self.out_files())
    }

    /// The revisions a host holds once it took these lists. The device list
    /// is checked against the owner's key here.
    pub fn expect(&self, owner: &OwnerPublic) -> Result<Expect, GroupError> {
        let device_list = aegis_core::group_devices::verify(&self.device_list, owner)
            .map_err(|e| fail(format!("device list: {e}")))?
            .list()
            .revision;
        Ok(Expect {
            server_list: server_list_revision(&self.server_list)?,
            device_list,
        })
    }

    pub fn load(dir: &Path) -> Result<Self, GroupError> {
        let read =
            |path: &Path| std::fs::read(path).map_err(|e| fail(format!("{}: {e}", path.display())));
        let mut ca_files = Vec::new();
        let entries = std::fs::read_dir(dir.join("ca")).map_err(|e| fail(format!("ca: {e}")))?;
        for entry in entries {
            let name = entry
                .map_err(fail)?
                .file_name()
                .to_string_lossy()
                .into_owned();
            if !ca_name_ok(&name) {
                return Err(fail(format!("unexpected file ca/{name}")));
            }
            let pem = String::from_utf8(read(&dir.join("ca").join(&name))?).map_err(fail)?;
            ca_files.push((name, pem));
        }
        ca_files.sort();
        Ok(Self {
            server_list: read(&dir.join("server-list.json"))?,
            device_list: read(&dir.join("device-list.json"))?,
            ca_files,
        })
    }
}

/// `manifest.revision` of a signed server list.
pub fn server_list_revision(bytes: &[u8]) -> Result<u64, GroupError> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| fail("server list unreadable"))?;
    value["manifest"]["revision"]
        .as_u64()
        .ok_or_else(|| fail("server list has no revision"))
}

fn ca_name_ok(name: &str) -> bool {
    name.strip_prefix("fleet-ca-")
        .and_then(|rest| rest.strip_suffix(".pem"))
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The server binary of a signed package: signature, product key and the
/// install identity are checked here, before any host is touched.
pub struct VerifiedServer {
    pub binary: Vec<u8>,
    pub sha256: String,
    pub arch: String,
    /// The package's build number (0 when the package has none).
    pub build: u64,
}

pub fn verified_server(package: &[u8], key: &[u8; 32]) -> Result<VerifiedServer, GroupError> {
    crate::package_gate::require_product_key(key)?;
    let package = crate::package::verify_package(package, key)?;
    crate::package::release::require_install_identity(&package)?;
    Ok(VerifiedServer {
        sha256: crate::package::sha256_hex(&package.server),
        arch: package.manifest.arch.clone(),
        build: package.manifest.build_number.unwrap_or(0),
        binary: package.server,
    })
}

pub struct GroupRequest<'a> {
    pub center: &'a OwnerCenter,
    pub hosts: Vec<HostSpec>,
    pub server: VerifiedServer,
    pub slots: Vec<String>,
    pub lang: Lang,
}

pub(crate) async fn open(spec: &HostSpec, lang: Lang) -> Result<Session, GroupError> {
    let pinned = crate::hostkey::pinned_host_key(Some(&spec.fingerprint), lang)?;
    let mut session = Session::connect(&spec.host, spec.port, pinned, None, lang).await?;
    let pem = std::fs::read_to_string(&spec.identity_file)
        .map_err(|_| fail(format!("{}: identity file unreadable", spec.server_id)))?;
    let key = crate::identity::decode_identity(&pem, None, lang)?;
    if let Err(error) = session.auth_key(&spec.user, key).await {
        session.close().await;
        return Err(error.into());
    }
    Ok(session)
}

/// Runs `script` from stdin, as root when `root`, else as the SSH user.
pub(crate) async fn run(
    session: &mut Session,
    spec: &HostSpec,
    root: bool,
    script: &str,
    what: &str,
) -> Result<String, GroupError> {
    // The script goes on stdin: shell_quote takes no whitespace.
    let sudo = if root && spec.user != "root" {
        "sudo -n -- "
    } else {
        ""
    };
    let out = session
        .exec(&format!("{sudo}sh -s"), script.as_bytes(), STEP)
        .await?;
    if out.status != 0 {
        return Err(fail(format!(
            "{}: {what} failed: {}",
            spec.server_id,
            failure_reason(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// After a failed step the stage may still be on the host (an upload or the
/// root script failed before removing it): removed as the SSH user, who owns
/// it. The path is the one `mktemp` printed and `parse_stage` accepted.
pub(crate) async fn drop_stage(session: &mut Session, spec: &HostSpec, stage: &str) {
    let _ = run(
        session,
        spec,
        false,
        &format!("rm -rf -- {stage}"),
        "stage cleanup",
    )
    .await;
}

/// `mktemp -d` on the host, as the SSH user: `(uid, path)`.
pub(crate) async fn stage(
    session: &mut Session,
    spec: &HostSpec,
) -> Result<(u32, String), GroupError> {
    let out = run(session, spec, false, script::MAKE_STAGE, "stage directory").await?;
    script::parse_stage(&out).ok_or_else(|| fail(format!("{}: stage directory", spec.server_id)))
}

/// Steps 1-4 on one host: its public facts and the firewall line.
async fn prepare(
    spec: &HostSpec,
    server: &VerifiedServer,
    record: &[u8],
    group: &str,
    lang: Lang,
) -> Result<(ServerFacts, String), GroupError> {
    let mut session = open(spec, lang).await?;
    let result = async {
        run(
            &mut session,
            spec,
            true,
            script::CLEAN_HOST,
            "clean host check",
        )
        .await?;
        let (uid, stage) = stage(&mut session, spec).await?;
        let staged = async {
            session
                .upload(&format!("{stage}/aegis-server"), "0700", &server.binary)
                .await?;
            session
                .upload(&format!("{stage}/owner.json"), "0600", record)
                .await?;
            let text = script::prepare(group, spec, server, &stage, uid)?;
            run(&mut session, spec, true, &text, "prepare").await
        }
        .await;
        if staged.is_err() {
            drop_stage(&mut session, spec, &stage).await;
        }
        let out = staged?;
        let firewall = out
            .lines()
            .find_map(|line| line.strip_prefix("FIREWALL="))
            .unwrap_or("unknown")
            .to_owned();
        let line = out
            .lines()
            .rev()
            .find(|line| line.starts_with('{'))
            .ok_or_else(|| fail(format!("{}: no facts printed", spec.server_id)))?;
        let facts: ServerFacts = serde_json::from_str(line)
            .map_err(|_| fail(format!("{}: facts unreadable", spec.server_id)))?;
        if facts.server_id != spec.server_id {
            return Err(fail(format!(
                "{}: facts name another server",
                spec.server_id
            )));
        }
        Ok((facts, firewall))
    }
    .await;
    session.close().await;
    result
}

/// CA files first (the list names them), then both lists into `incoming`;
/// done when the server has taken both (`expect`). Returns the revisions the
/// host holds.
pub async fn distribute(
    spec: &HostSpec,
    files: &ListFiles,
    group: &str,
    expect: Expect,
    lang: Lang,
) -> Result<String, GroupError> {
    let mut session = open(spec, lang).await?;
    let result = async {
        let (uid, stage) = stage(&mut session, spec).await?;
        let sent = send_lists(&mut session, spec, files, group, expect, uid, &stage).await;
        if sent.is_err() {
            drop_stage(&mut session, spec, &stage).await;
        }
        sent
    }
    .await;
    session.close().await;
    result
}

async fn send_lists(
    session: &mut Session,
    spec: &HostSpec,
    files: &ListFiles,
    group: &str,
    expect: Expect,
    uid: u32,
    stage: &str,
) -> Result<String, GroupError> {
    {
        let mut names = Vec::new();
        for (name, pem) in &files.ca_files {
            if !ca_name_ok(name) {
                return Err(fail(format!("unexpected CA file name {name}")));
            }
            session
                .upload(&format!("{stage}/ca/{name}"), "0600", pem.as_bytes())
                .await?;
            names.push(name.clone());
        }
        session
            .upload(
                &format!("{stage}/server-list.json"),
                "0600",
                &files.server_list,
            )
            .await?;
        session
            .upload(
                &format!("{stage}/device-list.json"),
                "0600",
                &files.device_list,
            )
            .await?;
        let text = script::distribute(group, &spec.server_id, stage, uid, &names, expect)?;
        let out = run(session, spec, true, &text, "distribute").await?;
        Ok(out
            .lines()
            .find_map(|line| line.strip_prefix("ACCEPTED="))
            .unwrap_or("unknown")
            .to_owned())
    }
}

/// Hosts that passed prepare, with their facts and firewall line, and the
/// outcomes of those that failed (each undone on its host).
pub struct Prepared<'a> {
    pub facts: Vec<ServerFacts>,
    pub ready: Vec<(&'a HostSpec, String)>,
    pub failed: Vec<HostOutcome>,
}

/// Prepares each host in turn. With `facts_dir`, each host's public facts are
/// saved there (synced) the moment it is prepared, before any list is made.
pub async fn prepare_hosts<'a>(
    center: &OwnerCenter,
    hosts: &'a [HostSpec],
    server: &VerifiedServer,
    facts_dir: Option<&Path>,
    lang: Lang,
) -> Result<Prepared<'a>, GroupError> {
    let group = center.group_id().as_str().to_owned();
    let record = serde_json::to_vec(&center.record().map_err(|_| fail("owner record"))?)
        .map_err(|_| fail("owner record"))?;
    let mut done = Prepared {
        facts: Vec::new(),
        ready: Vec::new(),
        failed: Vec::new(),
    };
    for spec in hosts {
        match prepare(spec, server, &record, &group, lang).await {
            Ok((facts, firewall)) => {
                eprintln!("group: {} prepared (firewall: {firewall})", spec.server_id);
                if let Some(dir) = facts_dir {
                    let bytes = serde_json::to_vec(&facts).map_err(|_| fail("facts"))?;
                    let path = dir.join(format!("facts-{}.json", spec.server_id));
                    aegis_core::secret_file::write_private_new(&path, &bytes)
                        .map_err(|e| fail(format!("{}: {e}", path.display())))?;
                }
                done.facts.push(facts);
                done.ready.push((spec, firewall));
            }
            Err(error) => {
                eprintln!("group: {error}");
                done.failed.push(HostOutcome {
                    server_id: spec.server_id.clone(),
                    state: HostState::Failed,
                    firewall: None,
                    reason: Some(error.to_string()),
                });
            }
        }
    }
    Ok(done)
}

/// Lists to one prepared host: `installed` once it took them, or
/// `installed_without_lists`.
pub async fn hand_lists(
    spec: &HostSpec,
    firewall: String,
    files: &ListFiles,
    group: &str,
    expect: Expect,
    lang: Lang,
) -> HostOutcome {
    let (state, reason) = match distribute(spec, files, group, expect, lang).await {
        Ok(held) => {
            eprintln!("group: {} took both lists ({held})", spec.server_id);
            (HostState::Installed, None)
        }
        Err(error) => {
            eprintln!("group: {error}");
            (HostState::InstalledWithoutLists, Some(error.to_string()))
        }
    };
    HostOutcome {
        server_id: spec.server_id.clone(),
        state,
        firewall: Some(firewall),
        reason,
    }
}

/// `persist` gets the signed plan before any host receives it and must have
/// saved it durably: a run cut off later is finished from those bytes
/// (`group distribute`), never by signing the same revision again. Prepared
/// facts are saved in `out` as they arrive.
pub async fn install_group(
    request: &GroupRequest<'_>,
    out: &Path,
    persist: impl FnOnce(&InstallPlan) -> Result<(), GroupError>,
) -> Result<GroupReport, GroupError> {
    if request.hosts.is_empty() {
        return Err(fail("no hosts"));
    }
    let Prepared {
        facts: prepared,
        ready,
        failed: mut hosts,
    } = prepare_hosts(
        request.center,
        &request.hosts,
        &request.server,
        Some(out),
        request.lang,
    )
    .await?;
    if prepared.is_empty() {
        return Ok(GroupReport {
            hosts,
            prepared,
            plan: None,
        });
    }
    let without_lists =
        |hosts: &mut Vec<HostOutcome>, ready: Vec<(&HostSpec, String)>, why: &str| {
            for (spec, firewall) in ready {
                hosts.push(HostOutcome {
                    server_id: spec.server_id.clone(),
                    state: HostState::InstalledWithoutLists,
                    firewall: Some(firewall),
                    reason: Some(why.to_owned()),
                });
            }
        };
    let slots: Vec<&str> = request.slots.iter().map(String::as_str).collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| fail("clock"))?
        .as_secs();
    let made = match plan(request.center, &prepared, &slots, 1, now) {
        Ok(made) => made,
        Err(error) => {
            without_lists(&mut hosts, ready, &format!("plan: {error}"));
            return Ok(GroupReport {
                hosts,
                prepared,
                plan: None,
            });
        }
    };
    if let Err(error) = persist(&made) {
        without_lists(&mut hosts, ready, &format!("lists not saved: {error}"));
        return Ok(GroupReport {
            hosts,
            prepared,
            plan: None,
        });
    }
    let files = ListFiles::of(&made);
    let owner = request.center.public().map_err(|_| fail("owner record"))?;
    let expect = files.expect(&owner)?;
    let group = request.center.group_id().as_str();
    for (spec, firewall) in ready {
        hosts.push(hand_lists(spec, firewall, &files, group, expect, request.lang).await);
    }
    Ok(GroupReport {
        hosts,
        prepared,
        plan: Some(made),
    })
}

#[path = "group_install_script.rs"]
pub(crate) mod script;

#[cfg(test)]
#[path = "group_install_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "group_script_sandbox_tests.rs"]
mod sandbox_tests;

/// The host's error lines, last three at most, joined; a long line is cut.
pub(crate) fn failure_reason(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let tail = &lines[lines.len().saturating_sub(3)..];
    tail.iter()
        .map(|line| line.chars().take(300).collect::<String>())
        .collect::<Vec<_>>()
        .join("; ")
}
