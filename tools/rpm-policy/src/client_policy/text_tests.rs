use super::{parse_modules, review, SOURCE};
use crate::Error;

#[test]
fn reviewed_source_is_the_packaged_module() {
    assert!(review(SOURCE).is_ok());
    assert!(SOURCE.contains("(type aegis_client_t)\n"));
    assert!(SOURCE.contains("tun_socket"));
    assert!(SOURCE.contains("netlink_route_socket"));
    assert!(SOURCE.contains("unix_stream_socket"));
    assert!(SOURCE.contains("dns_port_t"));
    assert!(!SOURCE.contains("ipv6"));
}

#[test]
fn permissive_audit_and_ipv6_lines_are_refused() {
    for extra in [
        "(permissive aegis_client_t)\n",
        "(auditallow aegis_client_t self (process (signal)))\n",
        "(allow aegis_client_t self (tcp_socket (name_connect)))\n(type ipv6_node_t)\n",
    ] {
        let mut text = SOURCE.to_string();
        text.push_str(extra);
        assert_eq!(review(&text).unwrap_err(), Error::Selinux);
    }
}

#[test]
fn an_extra_allow_or_transition_is_refused() {
    let extra = SOURCE.replace(
        "(allow aegis_client_t self (capability (net_admin net_bind_service)))\n",
        "(allow aegis_client_t self (capability (net_admin sys_admin)))\n",
    );
    assert_ne!(extra, SOURCE);
    assert_eq!(review(&extra).unwrap_err(), Error::Selinux);
    let transition = SOURCE.replace(
        "(typetransition init_t aegis_client_exec_t process aegis_client_t)\n",
        "(typetransition aegis_client_t aegis_client_exec_t process aegis_client_t)\n",
    );
    assert_eq!(review(&transition).unwrap_err(), Error::Selinux);
    let missing = SOURCE.replacen(
        "(allow aegis_client_t dns_port_t (udp_socket (name_bind sendto recvfrom)))\n",
        "",
        1,
    );
    assert_ne!(missing, SOURCE);
    assert_eq!(review(&missing).unwrap_err(), Error::Selinux);
}

#[test]
fn unconfined_foreign_type_and_removed_neverallow_are_refused() {
    let unconfined = SOURCE.replace(
        "(type aegis_client_t)\n",
        "(type aegis_client_t)\n(type unconfined_t)\n",
    );
    assert_eq!(review(&unconfined).unwrap_err(), Error::Selinux);
    let foreign = SOURCE.replace(
        "(type aegis_client_t)\n",
        "(type aegis_client_t)\n(type aegis_client_extra_t)\n",
    );
    assert_ne!(foreign, SOURCE);
    assert_eq!(review(&foreign).unwrap_err(), Error::Selinux);
    let never = SOURCE.replacen(
        "(neverallow aegis_client_t self (packet_socket (create)))\n",
        "",
        1,
    );
    assert_ne!(never, SOURCE);
    assert_eq!(review(&never).unwrap_err(), Error::Selinux);
}

#[test]
fn module_list_rejects_a_foreign_column() {
    let text = "400 aegis_client cil\n100 base cil\n";
    let rows = parse_modules(text).unwrap();
    assert_eq!(
        rows,
        vec![(400, "aegis_client".into()), (100, "base".into())]
    );
    assert!(parse_modules("400 aegis_client cil extra\n").is_err());
    assert!(parse_modules("0400 aegis_client cil\n").is_err());
    assert!(parse_modules("400 bad$name cil\n").is_err());
    assert_eq!(parse_modules("").unwrap(), Vec::<(u32, String)>::new());
}
