//! Later life of an installed group: update the server binary on its hosts,
//! remove servers from the group (owner-signed lists first, then the hosts
//! are wiped) or remove the whole group.
//!
//! Every step on a host checks that host's install receipt names this group
//! and server. New lists are signed and handed to `persist` (which saves
//! them durably and reserves their revision) before any host receives them.
use crate::group_install::{
    distribute, drop_stage, hand_lists, open, prepare_hosts, run, script, stage, Expect,
    GroupError, HostOutcome, HostSpec, HostState, ListFiles, Prepared, VerifiedServer,
};
use crate::text::Lang;
use aegis_core::group_devices::{add_servers, remove_servers};
use aegis_core::owner_center::OwnerCenter;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct HostChange {
    pub server_id: String,
    /// `updated`, `rolled_back`, `removed`, `kept`, `received_lists`,
    /// `installed`, `installed_without_lists`, `failed`, `missing` (a group
    /// member that is not in the hosts file).
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn change(spec: &HostSpec, state: &'static str, detail: Option<String>) -> HostChange {
    HostChange {
        server_id: spec.server_id.clone(),
        state,
        detail,
    }
}

async fn update_one(
    spec: &HostSpec,
    server: &VerifiedServer,
    group: &str,
    allow_downgrade: bool,
    lang: Lang,
) -> Result<String, GroupError> {
    let mut session = open(spec, lang).await?;
    let result = async {
        let (uid, stage) = stage(&mut session, spec).await?;
        let done = async {
            session
                .upload(&format!("{stage}/aegis-server"), "0700", &server.binary)
                .await?;
            let text =
                script::update(group, &spec.server_id, server, &stage, uid, allow_downgrade)?;
            run(&mut session, spec, true, &text, "update").await
        }
        .await;
        if done.is_err() {
            drop_stage(&mut session, spec, &stage).await;
        }
        done
    }
    .await;
    session.close().await;
    result
}

/// One host at a time: a failed or rolled-back host stops the rollout, so
/// a bad build never reaches the whole group.
pub async fn update_group(
    hosts: &[HostSpec],
    server: &VerifiedServer,
    group: &str,
    allow_downgrade: bool,
    lang: Lang,
) -> Vec<HostChange> {
    let mut changes = Vec::new();
    for spec in hosts {
        let outcome = update_one(spec, server, group, allow_downgrade, lang).await;
        let line = |out: &str, key: &str| {
            out.lines()
                .find_map(|line| line.strip_prefix(key).map(str::to_owned))
        };
        let stop = match outcome {
            Ok(out) => match (line(&out, "UPDATED="), line(&out, "ROLLED_BACK=")) {
                (Some(builds), _) => {
                    changes.push(change(spec, "updated", Some(builds)));
                    false
                }
                (None, Some(build)) => {
                    changes.push(change(
                        spec,
                        "rolled_back",
                        Some(format!("kept build {build}")),
                    ));
                    true
                }
                _ => {
                    changes.push(change(spec, "failed", Some("no result line".into())));
                    true
                }
            },
            Err(error) => {
                changes.push(change(spec, "failed", Some(error.to_string())));
                true
            }
        };
        if stop {
            break;
        }
    }
    changes
}

async fn wipe_one(spec: &HostSpec, group: &str, lang: Lang) -> Result<String, GroupError> {
    let text = script::wipe(group, &spec.server_id)?;
    let mut session = open(spec, lang).await?;
    let result = run(&mut session, spec, true, &text, "remove").await;
    session.close().await;
    let out = result?;
    Ok(out
        .lines()
        .find_map(|line| line.strip_prefix("REMOVED="))
        .unwrap_or("unknown")
        .to_owned())
}

/// Ids named in a signed server list (read only; the list was checked when
/// it was signed or loaded).
pub fn listed_ids(server_list: &[u8]) -> Result<Vec<String>, GroupError> {
    let value: serde_json::Value = serde_json::from_slice(server_list)
        .map_err(|_| GroupError("server list unreadable".into()))?;
    let servers = value["manifest"]["servers"]
        .as_array()
        .ok_or_else(|| GroupError("server list has no servers".into()))?;
    servers
        .iter()
        .map(|server| {
            server["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| GroupError("server list entry without id".into()))
        })
        .collect()
}

/// Members of the signed `server_list` that have no entry in `hosts`.
pub fn missing_members(server_list: &[u8], hosts: &[HostSpec]) -> Result<Vec<String>, GroupError> {
    Ok(listed_ids(server_list)?
        .into_iter()
        .filter(|id| !hosts.iter().any(|spec| &spec.server_id == id))
        .collect())
}

/// The next revision of both lists without `ids`, signed here. No host is
/// touched: the caller saves it before [`deliver_removal`].
pub fn plan_removal(
    center: &OwnerCenter,
    saved: &ListFiles,
    ids: &[String],
    now: u64,
) -> Result<(ListFiles, Expect), GroupError> {
    let ids_ref: Vec<&str> = ids.iter().map(String::as_str).collect();
    let removal = remove_servers(
        center,
        &saved.server_list,
        &saved.device_list,
        &ids_ref,
        now,
    )
    .map_err(|e| GroupError(format!("lists: {e}")))?;
    let next = ListFiles {
        server_list: removal.server_list,
        device_list: removal.device_list,
        ca_files: saved.ca_files.clone(),
    };
    let owner = center
        .public()
        .map_err(|_| GroupError("owner record".into()))?;
    let expect = next.expect(&owner)?;
    Ok((next, expect))
}

/// The saved lists go to every remaining host; only when every member of the
/// new server list is in `hosts` and took both are the removed hosts wiped.
/// Otherwise the removed hosts stay as they are (`kept`) and the same command
/// with `--resume` finishes it. A member missing from `hosts` is reported as
/// `missing`: nothing proves it took the lists.
pub async fn deliver_removal(
    hosts: &[HostSpec],
    next: &ListFiles,
    expect: Expect,
    ids: &[String],
    group: &str,
    lang: Lang,
) -> Vec<HostChange> {
    let mut changes = Vec::new();
    // An unreadable list counts as no member confirmed: nothing is wiped.
    let members = listed_ids(&next.server_list).unwrap_or_default();
    for spec in hosts.iter().filter(|spec| !ids.contains(&spec.server_id)) {
        changes.push(match distribute(spec, next, group, expect, lang).await {
            Ok(held) => change(spec, "received_lists", Some(format!("holds {held}"))),
            Err(error) => change(spec, "failed", Some(error.to_string())),
        });
    }
    for id in members
        .iter()
        .filter(|id| !hosts.iter().any(|spec| &spec.server_id == *id))
    {
        changes.push(HostChange {
            server_id: id.clone(),
            state: "missing",
            detail: Some(
                "in the group but not in the hosts file: not known to hold the lists".into(),
            ),
        });
    }
    let delivered = !members.is_empty()
        && members.iter().all(|id| {
            changes
                .iter()
                .any(|c| &c.server_id == id && c.state == "received_lists")
        })
        && changes.iter().all(|c| c.state == "received_lists");
    for spec in hosts.iter().filter(|spec| ids.contains(&spec.server_id)) {
        if !delivered {
            changes.push(change(
                spec,
                "kept",
                Some(
                    "not wiped: not every remaining host took the lists; rerun with --resume"
                        .into(),
                ),
            ));
            continue;
        }
        changes.push(match wipe_one(spec, group, lang).await {
            Ok(firewall) => change(spec, "removed", Some(format!("firewall: {firewall}"))),
            Err(error) => change(spec, "failed", Some(error.to_string())),
        });
    }
    changes
}

/// The whole group: every host whose receipt names `group` is wiped.
pub async fn remove_group(hosts: &[HostSpec], group: &str, lang: Lang) -> Vec<HostChange> {
    let mut changes = Vec::new();
    for spec in hosts {
        changes.push(match wipe_one(spec, group, lang).await {
            Ok(firewall) => change(spec, "removed", Some(format!("firewall: {firewall}"))),
            Err(error) => change(spec, "failed", Some(error.to_string())),
        });
    }
    changes
}

fn from_outcome(outcome: HostOutcome) -> HostChange {
    let state = match outcome.state {
        HostState::Installed => "installed",
        HostState::InstalledWithoutLists => "installed_without_lists",
        HostState::Failed => "failed",
    };
    let detail = match (outcome.firewall, outcome.reason) {
        (_, Some(reason)) => Some(reason),
        (Some(firewall), None) => Some(format!("firewall: {firewall}")),
        (None, None) => None,
    };
    HostChange {
        server_id: outcome.server_id,
        state,
        detail,
    }
}

/// What `group add` needs besides the hosts.
pub struct AddRequest<'a> {
    pub center: &'a OwnerCenter,
    pub saved: &'a ListFiles,
    pub ids: &'a [String],
    pub server: &'a VerifiedServer,
    pub now: u64,
    /// Prepared hosts' facts are saved here as they arrive.
    pub out: &'a std::path::Path,
    pub lang: Lang,
}

/// Adds the hosts named in `ids` to an installed group: each is prepared
/// (a failed one is undone on its host and left out), the next revision of
/// both lists naming the prepared ones is signed here and handed to
/// `persist`, then every host gets it with the new CA files. `None` when no
/// new host could be prepared or the lists could not be saved (then the
/// prepared hosts are reported `installed_without_lists`).
pub async fn add_to_group(
    request: &AddRequest<'_>,
    hosts: &[HostSpec],
    persist: impl FnOnce(&ListFiles, Expect) -> Result<(), GroupError>,
) -> Result<(Option<ListFiles>, Vec<HostChange>), GroupError> {
    let AddRequest {
        center,
        saved,
        ids,
        server,
        now,
        out,
        lang,
    } = *request;
    let new: Vec<HostSpec> = hosts
        .iter()
        .filter(|spec| ids.contains(&spec.server_id))
        .cloned()
        .collect();
    if new.len() != ids.len() {
        return Err(GroupError(
            "every --server must be in the hosts file".into(),
        ));
    }
    let Prepared {
        facts,
        ready,
        failed,
    } = prepare_hosts(center, &new, server, Some(out), lang).await?;
    let mut changes: Vec<HostChange> = failed.into_iter().map(from_outcome).collect();
    if facts.is_empty() {
        return Ok((None, changes));
    }
    let unsent = |changes: &mut Vec<HostChange>, ready: Vec<(&HostSpec, String)>, why: String| {
        for (spec, _) in ready {
            changes.push(change(spec, "installed_without_lists", Some(why.clone())));
        }
    };
    let added = match add_servers(center, &saved.server_list, &saved.device_list, &facts, now) {
        Ok(added) => added,
        Err(error) => {
            unsent(&mut changes, ready, format!("lists: {error}"));
            return Ok((None, changes));
        }
    };
    let mut ca_files = saved.ca_files.clone();
    for file in added.ca_files {
        if !ca_files.iter().any(|(name, _)| name == &file.0) {
            ca_files.push(file);
        }
    }
    let next = ListFiles {
        server_list: added.server_list,
        device_list: added.device_list,
        ca_files,
    };
    let owner = center
        .public()
        .map_err(|_| GroupError("owner record".into()))?;
    let expect = next.expect(&owner)?;
    if let Err(error) = persist(&next, expect) {
        unsent(&mut changes, ready, format!("lists not saved: {error}"));
        return Ok((None, changes));
    }
    let group = center.group_id().as_str();
    for (spec, firewall) in ready {
        changes.push(from_outcome(
            hand_lists(spec, firewall, &next, group, expect, lang).await,
        ));
    }
    for spec in hosts.iter().filter(|spec| !ids.contains(&spec.server_id)) {
        changes.push(match distribute(spec, &next, group, expect, lang).await {
            Ok(held) => change(spec, "received_lists", Some(format!("holds {held}"))),
            Err(error) => change(spec, "failed", Some(error.to_string())),
        });
    }
    Ok((Some(next), changes))
}

#[cfg(test)]
#[path = "group_lifecycle_tests.rs"]
mod tests;
