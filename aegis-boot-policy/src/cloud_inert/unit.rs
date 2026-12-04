use super::{need, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Unit {
    pub executable: String,
    pub argv: Vec<String>,
    pub pulls: BTreeSet<String>,
}

pub(super) fn dropins(id: &str) -> Vec<String> {
    let mut result = vec![format!("{id}.d"), "service.d".into()];
    if let Some(stem) = id.strip_suffix(".service") {
        for (index, _) in stem.match_indices('-') {
            result.push(format!("{}-.service.d", &stem[..index]));
        }
    }
    result
}

pub(super) fn name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@+-".contains(&b))
        && raw.contains('.')
        && !raw.starts_with('.')
}

pub(super) fn cloud(raw: &str) -> bool {
    ["cloud-init", "cloud-config", "cloud-final"]
        .iter()
        .any(|p| raw.starts_with(p))
}

/// Closed syntax, parsed structurally. A missing ExecStart does not erase Wants.
/// Reject specifiers, command prefixes, continuations and unknown executable roles.
pub(super) fn parse(raw: &[u8]) -> Result<Unit> {
    need(
        raw.len() <= 65536 && raw.is_ascii() && raw.ends_with(b"\n"),
        "unit_encoding",
    )?;
    let text = std::str::from_utf8(raw).map_err(|_| "unit_encoding")?;
    let mut section = "";
    let mut executable = None;
    let mut argv = Vec::new();
    let mut pulls = BTreeSet::new();
    let mut service = BTreeMap::new();
    let mut no_defaults = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        need(
            !line.ends_with('\\') && !line.contains(['\r', '%', '\0']),
            "unit_dynamic_syntax",
        )?;
        if line.starts_with('[') {
            need(
                ["[Unit]", "[Service]", "[Install]"].contains(&line),
                "unit_section",
            )?;
            section = line;
            continue;
        }
        let (key, value) = line.split_once('=').ok_or("unit_assignment")?;
        need(!value.is_empty(), "unit_reset")?;
        match (section, key) {
            ("[Unit]", "Description" | "Documentation") => {}
            ("[Unit]", "DefaultDependencies") => {
                need(value == "no" && !no_defaults, "unit_defaults")?;
                no_defaults = true;
            }
            ("[Unit]", "Wants" | "Requires" | "BindsTo" | "Upholds") => {
                for word in value.split_ascii_whitespace() {
                    need(name(word), "unit_dependency")?;
                    pulls.insert(word.into());
                }
            }
            ("[Unit]", "After" | "Before" | "Conflicts") | ("[Install]", "WantedBy") => {
                need(value.split_ascii_whitespace().all(name), "unit_ordering")?;
            }
            ("[Unit]", "ConditionPathExists") => {
                need(value == "!/etc/cloud/cloud-init.disabled", "unit_condition")?
            }
            ("[Unit]", "ConditionKernelCommandLine") => {
                need(value == "!cloud-init=disabled", "unit_condition")?
            }
            ("[Unit]", "ConditionEnvironment") => need(
                value == "!KERNEL_CMDLINE=cloud-init=disabled",
                "unit_condition",
            )?,
            ("[Service]", "ExecStart") => {
                need(
                    executable.is_none() && !value.contains(['$', '`', '"', '\'', '\\', ';']),
                    "unit_command",
                )?;
                let words: Vec<_> = value.split_ascii_whitespace().collect();
                let path = *words.first().ok_or("unit_command")?;
                need(
                    path.starts_with('/')
                        && !path.ends_with('/')
                        && path.len() <= 4096
                        && path[1..].split('/').all(|p| {
                            !p.is_empty()
                                && p != "."
                                && p != ".."
                                && p.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
                        }),
                    "unit_command",
                )?;
                // Only the exact cloud-init entry point found in supported unit fixtures.
                // Its absence is proved separately; a missing arbitrary command grants nothing.
                need(["/usr/bin/cloud-init"].contains(&path), "unit_wrapper")?;
                need(
                    words.len() <= 32
                        && words.iter().skip(1).all(|word| {
                            word.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_.=:+/-".contains(&b))
                        }),
                    "unit_command",
                )?;
                executable = Some(path.into());
                argv = words.into_iter().map(String::from).collect();
            }
            ("[Service]", "Type" | "RemainAfterExit" | "TimeoutSec" | "StandardOutput") => {
                need(service.insert(key, value).is_none(), "unit_duplicate")?;
                need(
                    match key {
                        "Type" => value == "oneshot",
                        "RemainAfterExit" => value == "yes",
                        "TimeoutSec" => value == "0",
                        "StandardOutput" => value == "journal+console",
                        _ => false,
                    },
                    "unit_service",
                )?;
            }
            _ => return Err("unit_unknown_directive"),
        }
    }
    need(no_defaults, "unit_defaults")?;
    need(service.get("Type") == Some(&"oneshot"), "unit_type")?;
    Ok(Unit {
        executable: executable.ok_or("unit_exec_missing")?,
        argv,
        pulls,
    })
}

pub(super) const FIELDS: &[&str] = &[
    "Id",
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "FragmentPath",
    "SourcePath",
    "DropInPaths",
    "NeedDaemonReload",
    "MainPID",
    "ControlPID",
    "ControlGroup",
    "Job",
    "InactiveExitTimestampMonotonic",
    "ActiveEnterTimestampMonotonic",
    "ExecMainStartTimestampMonotonic",
    "ExecMainExitTimestampMonotonic",
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecStop",
    "ExecStopPost",
    "Wants",
    "Requires",
    "Requisite",
    "BindsTo",
    "Upholds",
    "OnFailure",
    "OnSuccess",
    "Triggers",
    "TriggeredBy",
];

pub(super) fn properties(raw: &str) -> Result<BTreeMap<String, String>> {
    need(raw.is_ascii() && raw.len() <= 65536, "pid1_encoding")?;
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let (key, value) = line.split_once('=').ok_or("pid1_field")?;
        need(
            FIELDS.contains(&key) && map.insert(key.into(), value.into()).is_none(),
            "pid1_field",
        )?;
    }
    need(map.len() == FIELDS.len(), "pid1_missing_field")?;
    Ok(map)
}

/// Validate the non-command state separately; effective ExecStart is compared by collector.
pub(super) fn quiet(map: &BTreeMap<String, String>, id: &str, fragment: &str) -> Result<()> {
    need(
        map.len() == FIELDS.len() && FIELDS.iter().all(|k| map.contains_key(*k)),
        "pid1_missing_field",
    )?;
    need(
        map["Id"] == id
            && map["FragmentPath"] == fragment
            && map["SourcePath"].is_empty()
            && map["LoadState"]
                == if fragment.is_empty() {
                    "not-found"
                } else {
                    "loaded"
                }
            && map["ActiveState"] == "inactive"
            && map["SubState"] == "dead"
            && map["NeedDaemonReload"] == "no"
            && if fragment.is_empty() {
                map["UnitFileState"].is_empty()
            } else {
                ["disabled", "static"].contains(&map["UnitFileState"].as_str())
            },
        "pid1_state",
    )?;
    for key in [
        "MainPID",
        "ControlPID",
        "InactiveExitTimestampMonotonic",
        "ActiveEnterTimestampMonotonic",
        "ExecMainStartTimestampMonotonic",
        "ExecMainExitTimestampMonotonic",
    ] {
        need(map[key] == "0", "pid1_activity")?;
    }
    for key in [
        "DropInPaths",
        "ControlGroup",
        "Job",
        "ExecCondition",
        "ExecStartPre",
        "ExecStartPost",
        "ExecStop",
        "ExecStopPost",
        "Requisite",
        "BindsTo",
        "Upholds",
        "OnFailure",
        "OnSuccess",
        "Triggers",
        "TriggeredBy",
    ] {
        need(map[key].is_empty(), "pid1_side_effect")?;
    }
    Ok(())
}
