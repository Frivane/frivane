//! The packaged CIL is the reviewed source. A substitution is a refusal.
use crate::{Error, Result};
use std::collections::BTreeSet;

pub const SOURCE: &str = include_str!("../../../../packaging/rpm/aegis_client.cil");

const BANNED: &[&str] = &[
    "permissive",
    "audit2allow",
    "auditallow",
    "unconfined",
    "ipv6",
];

/// One statement past the packaged module still fails the closed lists.
/// The cap is only the bound that rejects a much larger substitution.
const STATEMENT_LIMIT: usize = 96;

const TYPES: &[&str] = &[
    "aegis_client_t",
    "aegis_client_exec_t",
    "aegis_client_lib_t",
    "aegis_client_state_t",
    "aegis_client_conf_t",
    "aegis_client_identity_t",
    "aegis_client_log_t",
];

const ATTRIBUTES: &[&str] = &[
    "(typeattributeset domain (aegis_client_t))",
    "(typeattributeset file_type (aegis_client_exec_t aegis_client_lib_t aegis_client_state_t aegis_client_conf_t aegis_client_identity_t aegis_client_log_t))",
    "(typeattributeset exec_type (aegis_client_exec_t))",
    "(typeattributeset entry_type (aegis_client_exec_t))",
];

const FILECONS: &[&str] = &[
    "(filecon \"/usr/local/bin/aegis-client\" file (system_u object_r aegis_client_exec_t ((s0) (s0))))",
    "(filecon \"/usr/local/lib/aegis\" dir (system_u object_r aegis_client_lib_t ((s0) (s0))))",
    "(filecon \"/usr/local/lib/aegis/.*\" any (system_u object_r aegis_client_lib_t ((s0) (s0))))",
    "(filecon \"/var/lib/aegis-client\" dir (system_u object_r aegis_client_state_t ((s0) (s0))))",
    "(filecon \"/var/lib/aegis-client/.*\" any (system_u object_r aegis_client_state_t ((s0) (s0))))",
    "(filecon \"/var/lib/aegis-install/client/carrier-memory\" dir (system_u object_r aegis_client_state_t ((s0) (s0))))",
    "(filecon \"/var/lib/aegis-install/client/carrier-memory/.*\" any (system_u object_r aegis_client_state_t ((s0) (s0))))",
    "(filecon \"/etc/aegis/client\" dir (system_u object_r aegis_client_conf_t ((s0) (s0))))",
    "(filecon \"/etc/aegis/client/.*\" any (system_u object_r aegis_client_conf_t ((s0) (s0))))",
    "(filecon \"/var/lib/aegis-identity\" dir (system_u object_r aegis_client_identity_t ((s0) (s0))))",
    "(filecon \"/var/lib/aegis-identity/.*\" any (system_u object_r aegis_client_identity_t ((s0) (s0))))",
    "(filecon \"/var/log/aegis-client\" dir (system_u object_r aegis_client_log_t ((s0) (s0))))",
    "(filecon \"/var/log/aegis-client/.*\" any (system_u object_r aegis_client_log_t ((s0) (s0))))",
];

const OBJECT_ROLES: &[&str] = &[
    "(roletype object_r aegis_client_exec_t)",
    "(roletype object_r aegis_client_lib_t)",
    "(roletype object_r aegis_client_state_t)",
    "(roletype object_r aegis_client_conf_t)",
    "(roletype object_r aegis_client_identity_t)",
    "(roletype object_r aegis_client_log_t)",
];

const TRANSITION: &str = "(typetransition init_t aegis_client_exec_t process aegis_client_t)";

const ALLOWS: &[&str] = &[
    "(allow init_t aegis_client_exec_t (file (getattr open read execute map)))",
    "(allow init_t aegis_client_t (process (transition siginh rlimitinh noatsecure)))",
    "(allow init_t aegis_client_t (process2 (nnp_transition nosuid_transition)))",
    "(allow init_t aegis_client_state_t (dir (mounton)))",
    "(allow aegis_client_t aegis_client_exec_t (file (entrypoint getattr open read execute map ioctl)))",
    "(allow aegis_client_t self (process (fork sigchld signal getsched setsched)))",
    "(allow aegis_client_t self (capability (net_admin net_bind_service)))",
    "(allow aegis_client_t self (tun_socket (create read write getattr setattr ioctl)))",
    "(allow aegis_client_t tun_tap_device_t (chr_file (read write open getattr ioctl)))",
    "(allow aegis_client_t kernel_t (system (module_request)))",
    "(allow aegis_client_t self (netlink_route_socket (create bind getattr setattr read write nlmsg_read nlmsg_write setopt ioctl connect)))",
    "(allow aegis_client_t self (netlink_netfilter_socket (create bind getattr setattr read write connect getopt setopt ioctl)))",
    "(allow aegis_client_t self (unix_stream_socket (create bind listen accept connect getattr read write getopt setopt ioctl shutdown)))",
    "(allow aegis_client_t self (unix_dgram_socket (create connect getattr read write sendto getopt setopt)))",
    "(allow aegis_client_t init_t (unix_stream_socket (ioctl read write)))",
    "(allow aegis_client_t init_var_run_t (dir (search getattr)))",
    "(allow aegis_client_t init_var_run_t (sock_file (write)))",
    "(allow aegis_client_t kernel_t (unix_dgram_socket (sendto)))",
    "(allow aegis_client_t ifconfig_exec_t (file (read open getattr execute execute_no_trans map)))",
    "(allow aegis_client_t aegis_client_state_t (dir (search add_name remove_name read open write getattr setattr create rmdir)))",
    "(allow aegis_client_t aegis_client_state_t (file (create read write open getattr setattr rename link unlink append ioctl lock)))",
    "(allow aegis_client_t aegis_client_state_t (sock_file (create read write open getattr unlink)))",
    "(allow aegis_client_t aegis_client_conf_t (dir (search read open getattr)))",
    "(allow aegis_client_t aegis_client_conf_t (file (read open getattr ioctl)))",
    "(allow aegis_client_t aegis_client_identity_t (dir (search read open getattr add_name remove_name write)))",
    "(allow aegis_client_t aegis_client_identity_t (file (read write create open getattr setattr rename link unlink append ioctl lock)))",
    "(allow aegis_client_t aegis_client_log_t (dir (search read open getattr add_name remove_name write)))",
    "(allow aegis_client_t aegis_client_log_t (file (read write create open getattr setattr append rename unlink ioctl lock)))",
    "(allow aegis_client_t passwd_file_t (file (read open getattr)))",
    "(allow aegis_client_t proc_t (file (read open getattr)))",
    "(allow aegis_client_t proc_net_t (lnk_file (read getattr)))",
    "(allow aegis_client_t proc_net_t (dir (search read open getattr)))",
    "(allow aegis_client_t proc_net_t (file (read open getattr)))",
    "(allow aegis_client_t cgroup_t (dir (search getattr)))",
    "(allow aegis_client_t cgroup_t (file (read open getattr)))",
    "(allow aegis_client_t sssd_var_lib_t (dir (search getattr)))",
    "(allow aegis_client_t sssd_public_t (dir (search getattr)))",
    "(allow aegis_client_t sssd_public_t (file (read open getattr)))",
    "(allow aegis_client_t http_port_t (tcp_socket (name_connect)))",
    "(allow aegis_client_t unreserved_port_t (tcp_socket (name_connect name_bind)))",
    "(allow aegis_client_t unreserved_port_t (udp_socket (name_bind)))",
    "(allow aegis_client_t ephemeral_port_t (tcp_socket (name_connect name_bind)))",
    "(allow aegis_client_t ephemeral_port_t (udp_socket (name_bind)))",
    "(allow aegis_client_t aegis_client_lib_t (dir (search read open getattr)))",
    "(allow aegis_client_t aegis_client_lib_t (file (read open getattr execute map ioctl)))",
    "(allow aegis_client_t self (udp_socket (create getattr setattr read write bind connect getopt setopt ioctl)))",
    "(allow aegis_client_t self (tcp_socket (create getattr setattr read write bind listen accept connect getopt setopt ioctl shutdown)))",
    "(allow aegis_client_t dns_port_t (udp_socket (name_bind sendto recvfrom)))",
    "(allow aegis_client_t dns_port_t (tcp_socket (name_connect)))",
    "(allow aegis_client_t node_t (udp_socket (node_bind)))",
    "(allow aegis_client_t node_t (tcp_socket (node_bind)))",
    "(allow aegis_client_t netif_t (udp_socket (sendto recvfrom)))",
    "(allow aegis_client_t netif_t (tcp_socket (sendto recvfrom)))",
];

const NEVER: &[&str] = &[
    "(neverallow aegis_client_t domain (process (transition dyntransition)))",
    "(neverallow aegis_client_t self (rawip_socket (create)))",
    "(neverallow aegis_client_t self (packet_socket (create)))",
];

pub fn review(text: &str) -> Result<()> {
    if text.len() > 65536 || BANNED.iter().any(|word| text.contains(word)) {
        return Err(Error::Selinux);
    }
    let lines = statements(text)?;
    let mut found = Found::default();
    for line in lines {
        classify(line, &mut found)?;
    }
    if found.role != 1
        || found.transition != 1
        || !exact(&found.types, TYPES)
        || !exact(&found.object_roles, OBJECT_ROLES)
    {
        return Err(Error::Selinux);
    }
    if !exact(&found.attributes, ATTRIBUTES)
        || !exact(&found.filecons, FILECONS)
        || !exact(&found.allows, ALLOWS)
        || !exact(&found.never, NEVER)
    {
        return Err(Error::Selinux);
    }
    Ok(())
}

#[derive(Default)]
struct Found<'a> {
    types: Vec<&'a str>,
    attributes: Vec<&'a str>,
    filecons: Vec<&'a str>,
    allows: Vec<&'a str>,
    never: Vec<&'a str>,
    role: usize,
    object_roles: Vec<&'a str>,
    transition: usize,
}

fn statements(text: &str) -> Result<Vec<&str>> {
    if !text.ends_with('\n') {
        return Err(Error::Format);
    }
    let mut lines = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.len() > 240 || line.chars().any(|c| c.is_control()) {
            return Err(Error::Format);
        }
        // A full-line CIL comment is not a statement. A parenthesis in it is
        // not a comment: the closed lists would otherwise ignore policy text.
        if line.starts_with(';') {
            if line.contains('(') || line.contains(')') {
                return Err(Error::Format);
            }
            continue;
        }
        let open = line.chars().filter(|c| *c == '(').count();
        let close = line.chars().filter(|c| *c == ')').count();
        if open != close || !line.starts_with('(') || !line.ends_with(')') {
            return Err(Error::Format);
        }
        lines.push(line);
    }
    if lines.is_empty() || lines.len() > STATEMENT_LIMIT {
        return Err(Error::Limit);
    }
    Ok(lines)
}

fn classify<'a>(line: &'a str, found: &mut Found<'a>) -> Result<()> {
    if let Some(name) = line.strip_prefix("(type ") {
        let name = name.strip_suffix(')').ok_or(Error::Format)?;
        if !TYPES.contains(&name) {
            return Err(Error::Selinux);
        }
        found.types.push(name);
        return Ok(());
    }
    if line == "(roletype system_r aegis_client_t)" {
        found.role += 1;
        return Ok(());
    }
    if OBJECT_ROLES.contains(&line) {
        found.object_roles.push(line);
        return Ok(());
    }
    if line == TRANSITION {
        found.transition += 1;
        return Ok(());
    }
    if line.starts_with("(typeattributeset ") {
        found.attributes.push(line);
        return Ok(());
    }
    if line.starts_with("(filecon ") {
        found.filecons.push(line);
        return Ok(());
    }
    if line.starts_with("(allow ") {
        found.allows.push(line);
        return Ok(());
    }
    if line.starts_with("(neverallow ") {
        found.never.push(line);
        return Ok(());
    }
    Err(Error::Selinux)
}

fn exact(found: &[&str], expected: &[&str]) -> bool {
    if found.len() != expected.len() {
        return false;
    }
    let left: BTreeSet<_> = found.iter().collect();
    let right: BTreeSet<_> = expected.iter().collect();
    left.len() == expected.len() && left == right
}
