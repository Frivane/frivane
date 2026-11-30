//! Проверяемые ограничения, а не исключение firewalld из старого запрета.
use crate::{package::VerifiedPackage, sha256, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub family: String,
    pub table: String,
    pub name: String,
    pub kind: String,
    pub hook: String,
    pub priority: i32,
    pub policy: String,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallFacts {
    pub backend: String,
    pub firewalld_state: String,
    pub nftables_service: String,
    pub runtime_sha256: String,
    pub permanent_sha256: String,
    pub loaded_fragment_sha256: String,
    pub zones: Vec<String>,
    pub policies: Vec<String>,
    pub direct_rules: Vec<String>,
    pub unit_dropins: Vec<String>,
    pub forwarding: Vec<String>,
    pub chains: Vec<Chain>,
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug)]
pub struct FirewallBaseline {
    facts: FirewallFacts,
    own_chains: Vec<Chain>,
    package_sha256: String,
}

impl FirewallBaseline {
    pub fn capture(
        facts: FirewallFacts,
        package: &VerifiedPackage,
        reviewed_package_sha256: &str,
        expected_unit_sha256: &str,
        owned: Vec<Chain>,
    ) -> Result<Self> {
        if package.identity().name != "firewalld"
            || package.signer() != crate::boot::ALMA_PRIMARY
            || package.artifact_sha256() != reviewed_package_sha256
            || facts.backend != "nftables"
            || facts.firewalld_state != "active"
            || facts.nftables_service != "inactive-disabled"
            || !digest(&facts.runtime_sha256)
            || !digest(&facts.permanent_sha256)
            || facts.loaded_fragment_sha256 != expected_unit_sha256
            || !digest(expected_unit_sha256)
            || !facts.unit_dropins.is_empty()
            || !facts.direct_rules.is_empty()
            || !facts.forwarding.is_empty()
            || !facts.policies.is_empty()
            || facts.zones.len() != 1
            || !matches!(facts.zones[0].as_str(), "public" | "drop" | "block")
        {
            return Err(Error::Firewall);
        }
        if !package.files().iter().any(|f| {
            f.path == "/usr/lib/systemd/system/firewalld.service"
                && f.sha256 == expected_unit_sha256
        }) {
            return Err(Error::Firewall);
        }
        validate_chains(&facts.chains, false)?;
        validate_chains(&owned, true)?;
        if !owned
            .iter()
            .any(|c| c.hook == "output" && c.policy == "drop")
        {
            return Err(Error::Firewall);
        }
        let own_priorities: BTreeSet<_> = owned
            .iter()
            .map(|c| (c.family.as_str(), c.hook.as_str(), c.priority))
            .collect();
        if facts
            .chains
            .iter()
            .any(|c| own_priorities.contains(&(c.family.as_str(), c.hook.as_str(), c.priority)))
        {
            return Err(Error::Firewall);
        }
        Ok(Self {
            facts,
            own_chains: owned,
            package_sha256: package.artifact_sha256().into(),
        })
    }

    pub fn verify_event(
        &self,
        observed: &FirewallFacts,
        own_chains: &[Chain],
        package_sha256: &str,
    ) -> Result<()> {
        if observed != &self.facts
            || own_chains != self.own_chains
            || package_sha256 != self.package_sha256
        {
            return Err(Error::Firewall);
        }
        Ok(())
    }
    pub fn fingerprint(&self) -> Result<String> {
        Ok(sha256(
            &serde_json::to_vec(&self.facts).map_err(|_| Error::Format)?,
        ))
    }
}

fn validate_chains(chains: &[Chain], own: bool) -> Result<()> {
    if chains.is_empty() || chains.len() > 64 {
        return Err(Error::Firewall);
    }
    let mut seen = BTreeSet::new();
    for c in chains {
        if c.family != "inet"
            || c.table != if own { "aegis_guard" } else { "firewalld" }
            || !seen.insert((&c.table, &c.name))
            || !matches!(
                (c.kind.as_str(), c.hook.as_str()),
                ("regular", "")
                    | (
                        "filter",
                        "input" | "output" | "forward" | "prerouting" | "postrouting"
                    )
            )
            || !matches!(c.policy.as_str(), "accept" | "drop" | "none")
            || c.rules.len() > 1024
            || c.rules
                .iter()
                .any(|r| r.len() > 8192 || r.contains(['\n', '\r', '\0']))
        {
            return Err(Error::Firewall);
        }
        let names: Vec<_> = chains.iter().map(|c| c.name.as_str()).collect();
        for rule in &c.rules {
            crate::nft_filter::rule(rule, &names)?;
        }
        // Первый контракт проверяет закрытую преграду. Никаких общих accept,
        // произвольных mark или исключения для всех процессов root.
        if own
            && (c.policy != "drop"
                || c.kind != "filter"
                || c.hook != "output"
                || c.priority >= 0
                || !c.rules.is_empty())
        {
            return Err(Error::Firewall);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelinuxFacts {
    pub mode: String,
    pub permissive_domains: Vec<String>,
    pub booleans_sha256: String,
    pub loaded_modules_sha256: String,
    pub policy_type: String,
    pub policy_version: String,
    pub avc_before: u64,
    pub avc_after: u64,
    pub lost_audit_records: u64,
    pub file_labels: Vec<(String, String)>,
    pub process_domain: String,
    pub loaded_policy_sha256: String,
    pub runtime_probe_results: Vec<String>,
}

const SELINUX_LABELS: &[(&str, &str)] = &[
    (
        "/usr/local/bin/aegis-client",
        "system_u:object_r:aegis_client_exec_t:s0",
    ),
    (
        "/usr/local/lib/aegis",
        "system_u:object_r:aegis_client_lib_t:s0",
    ),
    (
        "/var/lib/aegis-client",
        "system_u:object_r:aegis_client_state_t:s0",
    ),
    (
        "/etc/aegis/client",
        "system_u:object_r:aegis_client_conf_t:s0",
    ),
];

fn labels(facts: &SelinuxFacts) -> bool {
    let actual: BTreeSet<_> = facts
        .file_labels
        .iter()
        .map(|(path, label)| (path.as_str(), label.as_str()))
        .collect();
    actual.len() == facts.file_labels.len() && actual == SELINUX_LABELS.iter().copied().collect()
}

pub fn verify_selinux(
    facts: &SelinuxFacts,
    baseline: &SelinuxFacts,
    policy: &VerifiedPackage,
) -> Result<()> {
    if policy.identity().name != "selinux-policy-targeted"
        || policy.signer() != crate::boot::ALMA_PRIMARY
        || facts.mode != "Enforcing"
        || !facts.permissive_domains.is_empty()
        || facts.booleans_sha256 != baseline.booleans_sha256
        || !digest(&facts.booleans_sha256)
        || facts.loaded_modules_sha256 != baseline.loaded_modules_sha256
        || !digest(&facts.loaded_modules_sha256)
        || facts.policy_type != "targeted"
        || facts.policy_version != baseline.policy_version
        || facts.avc_before != baseline.avc_after
        || facts.avc_after != facts.avc_before
        || facts.lost_audit_records != 0
        || facts.file_labels != baseline.file_labels
        || facts.process_domain != baseline.process_domain
        || facts.loaded_policy_sha256 != baseline.loaded_policy_sha256
        || !digest(&facts.loaded_policy_sha256)
        || !labels(facts)
        || facts.process_domain != "system_u:system_r:aegis_client_t:s0"
        || facts.runtime_probe_results
            != [
                "tun:pass",
                "netlink:pass",
                "broker:pass",
                "dns:pass",
                "ipv6:closed",
                "foreign-domain:denied",
            ]
    {
        return Err(Error::Selinux);
    }
    Ok(())
}
