//! The complete barrier table. It repeats only the accepts that the guard
//! itself grants while no client is bound.

use aegis_boot_policy::custody::guard_armed;

pub(crate) const CHAINS: [&str; 3] = ["output", "forward", "postroute"];

/// One nft batch that redefines the table in place. Flushing keeps its hooks:
/// a deleted and recreated table lets packets pass between two generations.
pub(crate) fn render(guard_state: &[u8]) -> String {
    let accepts = accepts(guard_state);
    let table = super::TABLE;
    format!(
        "add table inet {table}\n\
         flush table inet {table}\n\
         table inet {table} {{\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority 2147483647; policy drop;\n\
         {accepts}\t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority 10; policy drop;\n\
         \t}}\n\
         \tchain postroute {{\n\
         \t\ttype filter hook postrouting priority 2147483647; policy drop;\n\
         {accepts}\t}}\n\
         }}\n"
    )
}

/// Base chains of the barrier with the hooks that close the network.
const HOOKS: [(&str, &str); 3] = [
    ("output", "output"),
    ("forward", "forward"),
    ("postroute", "postrouting"),
];

/// A live listing is closed only when every own chain drops by default on its
/// hook. Another owner's chain beside them cannot admit a packet they drop.
pub(crate) fn dropping(listing: &str) -> bool {
    HOOKS.iter().all(|chain| filters(listing, chain))
}

/// Not one own chain drops by default on its hook.
pub(crate) fn open(listing: &str) -> bool {
    !HOOKS.iter().any(|chain| filters(listing, chain))
}

fn filters(listing: &str, (chain, hook): &(&str, &str)) -> bool {
    listing
        .split_once(&format!("chain {chain} {{"))
        .and_then(|(_, body)| body.split_once("policy "))
        .is_some_and(|(head, policy)| {
            head.contains(&format!("type filter hook {hook} ")) && policy.starts_with("drop;")
        })
}

/// The same definition as one transaction that first drops the old table.
pub(crate) fn replacing(rules: &str) -> String {
    let table = super::TABLE;
    rules.replacen(
        &format!("flush table inet {table}"),
        &format!("delete table inet {table}"),
        1,
    )
}

/// Each named chain, not only the count of policies, must drop.
pub(crate) fn drops_by_default(listing: &str) -> bool {
    CHAINS.iter().all(|chain| {
        listing
            .split_once(&format!("chain {chain} {{"))
            .and_then(|(_, body)| body.split_once("policy "))
            .is_some_and(|(_, policy)| policy.starts_with("drop;"))
    })
}

fn field(guard_state: &[u8], name: &str) -> String {
    String::from_utf8_lossy(guard_state)
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or_default()
        .to_owned()
}

/// Only an exact guard state may name a DHCP uplink.
pub(crate) fn dhcp(guard_state: &[u8]) -> bool {
    guard_armed(guard_state).is_ok()
        && ["dhcp4", "dhcp6"]
            .iter()
            .any(|name| field(guard_state, name) == "1")
}

fn accepts(guard_state: &[u8]) -> String {
    let mut rules = vec!["oifname \"lo\" accept".to_owned()];
    // Only an exact guard state may name the management exception.
    if guard_armed(guard_state).is_ok() {
        let field = |name| field(guard_state, name);
        let ports = field("management_ports").replace(',', ", ");
        if !ports.is_empty() {
            rules.push(format!(
                "oifname \"{}\" meta l4proto tcp ct direction reply ct original proto-dst {{ {ports} }} tcp sport {{ {ports} }} accept",
                field("uplink")
            ));
        }
        if field("dhcp4") == "1" {
            rules.push("ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept".to_owned());
        }
        if field("dhcp6") == "1" {
            rules.push("ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept".to_owned());
        }
    }
    rules.push(
        "ip6 hoplimit 255 ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type nd-router-solicit accept"
            .to_owned(),
    );
    // An on-link neighbour may solicit from its global address; the answer
    // and unicast reachability probes go to that address (RFC 4861 7.2.4).
    rules.push(
        "ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept"
            .to_owned(),
    );
    rules.iter().map(|rule| format!("\t\t{rule}\n")).collect()
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
