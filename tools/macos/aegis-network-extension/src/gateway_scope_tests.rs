use super::*;

const VMNET: &str = r#"{"schema":1,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[{"interface":"bridge100","client_cidrs":["192.168.64.0/24"]}]}"#;
const PORTS: &str = r#"{"ip_families":["ipv4"],"capture":"macos_utun_route_to","schema":2,"opt_in":true,"lan":[{"interface":"bridge101","client_cidrs":["192.168.2.0/25","192.168.2.128/26"],"port_scopes":[{"port":"en8","client_cidrs":["192.168.2.0/25"],"source_macs":["02:00:00:00:00:01"]},{"port":"en9","client_cidrs":["192.168.2.128/26"],"source_macs":[]}]}]}"#;

/// Python: `json.dumps(scope, sort_keys=True, separators=(",", ":"),
/// ensure_ascii=True)`, then SHA-256 (B-14 `scope_sha256`).
const VMNET_CANONICAL: &str = r#"{"capture":"macos_utun_route_to","ip_families":["ipv4"],"lan":[{"client_cidrs":["192.168.64.0/24"],"interface":"bridge100"}]}"#;
const VMNET_DIGEST: &str = "500f39ead5bec5ff4587a98ef9e307b7698cd789885e79ada3b16aa39bee0d98";
const PORTS_DIGEST: &str = "ff718f11b5a115cbc0fcb849fbfff3f824232eefd1311d32b2b27bf42f950681";
/// B-14's Linux digest of the same LAN with `listen_port` 15080.
const LINUX_SAME_LAN_DIGEST: &str =
    "2f40ef749db2d48c39aab91cf1dcd4589ace1eda2d465704eed08d750536ace2";

fn scope(text: &str) -> GatewayScope {
    GatewayScope::parse(text.as_bytes()).expect("scope admitted")
}

fn refused(text: &str) -> &'static str {
    GatewayScope::parse(text.as_bytes()).expect_err("scope refused")
}

#[test]
fn gateway_scope_digest_is_b14_canonical_json_sha256() {
    let vmnet = scope(VMNET);
    assert_eq!(vmnet.canonical_json(), VMNET_CANONICAL);
    assert_eq!(vmnet.digest(), VMNET_DIGEST);
    assert_eq!(scope(PORTS).digest(), PORTS_DIGEST);
    // Key order, whitespace and the file-only keys do not change it.
    let spaced = VMNET.replace(',', " ,\n ").replace(':', " : ");
    assert_eq!(scope(&spaced).digest(), VMNET_DIGEST);
    // The canonical file re-reads to the same scope and digest.
    let file = vmnet.to_file_json();
    assert_eq!(scope(&file), vmnet);
    assert_eq!(scope(&scope(PORTS).to_file_json()).digest(), PORTS_DIGEST);
    // Never equal to the Linux digest of the same LAN.
    assert_ne!(vmnet.digest(), LINUX_SAME_LAN_DIGEST);
    // CIDR order is part of the scope, as in B-14.
    let swapped = PORTS.replace(
        r#""client_cidrs":["192.168.2.0/25","192.168.2.128/26"],"port_scopes""#,
        r#""client_cidrs":["192.168.2.128/26","192.168.2.0/25"],"port_scopes""#,
    );
    assert_ne!(scope(&swapped).digest(), PORTS_DIGEST);
}

#[test]
fn gateway_scope_admits_the_vmnet_and_port_examples() {
    let vmnet = scope(VMNET);
    assert_eq!(vmnet.schema, 1);
    assert_eq!(vmnet.lan.interface, "bridge100");
    assert_eq!(
        vmnet.lan.client_cidrs,
        [Ipv4Net::parse("192.168.64.0/24").unwrap()]
    );
    assert_eq!(vmnet.lan.port_scopes, None);
    assert!(!vmnet.mac_scoped());
    let ports = scope(PORTS);
    let scopes = ports.lan.port_scopes.as_ref().unwrap();
    assert_eq!(scopes.len(), 2);
    assert_eq!(scopes[0].source_macs, [MacAddr([2, 0, 0, 0, 0, 1])]);
    assert!(ports.mac_scoped());
}

#[test]
fn gateway_scope_refusal_table() {
    let base = VMNET;
    let cases: &[(String, &str)] = &[
        (String::new(), "json_malformed"),
        ("{}".into(), "scope_fields"),
        (base.replace(r#""schema":1"#, r#""schema":3"#), "scope_schema_unsupported"),
        (base.replace(r#""schema":1"#, r#""schema":"1""#), "scope_schema_unsupported"),
        (base.replace(r#""schema":1"#, r#""schema":1.0"#), "json_number_not_integer"),
        (base.replace(r#""schema":1"#, r#""schema":01"#), "json_number_not_canonical"),
        (base.replace(r#""opt_in":true"#, r#""opt_in":false"#), "scope_opt_in_required"),
        (base.replace(r#""opt_in":true"#, r#""opt_in":1"#), "scope_opt_in_required"),
        (base.replace(r#"["ipv4"]"#, r#"["ipv4","ipv6"]"#), "scope_ipv4_only"),
        (base.replace(r#"["ipv4"]"#, r#"["ipv6"]"#), "scope_ipv4_only"),
        (base.replace(r#"["ipv4"]"#, "[]"), "scope_ipv4_only"),
        (base.replace("macos_utun_route_to", "linux_tproxy"), "scope_capture_mismatch"),
        (
            r#"{"schema":1,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[]}"#.into(),
            "scope_lan_required",
        ),
        (base.replace(r#""lan":["#, r#""lan":{"x":["#).replace("}]}", "}]}}"), "scope_lan_required"),
        (
            base.replace(
                r#"}]}"#,
                r#"},{"interface":"bridge101","client_cidrs":["192.168.65.0/24"]}]}"#,
            ),
            "scope_single_lan_only",
        ),
        (base.replace("bridge100", "bridge0"), "lan_interface_not_sharing_bridge"),
        (base.replace("bridge100", "bridge99"), "lan_interface_not_sharing_bridge"),
        (base.replace("bridge100", "bridge0100"), "lan_interface_not_sharing_bridge"),
        (base.replace("bridge100", "en0"), "lan_interface_not_sharing_bridge"),
        (base.replace("bridge100", "utun3"), "lan_interface_not_sharing_bridge"),
        (base.replace("bridge100", "bridge100 "), "lan_interface_not_sharing_bridge"),
        (base.replace(r#"["192.168.64.0/24"]"#, "[]"), "client_scope_required"),
        (base.replace("192.168.64.0/24", "192.168.64.1/24"), "cidr_host_bits_set"),
        (base.replace("192.168.64.0/24", "192.168.064.0/24"), "cidr_malformed"),
        (base.replace("192.168.64.0/24", "192.168.64.0/024"), "cidr_malformed"),
        (base.replace("192.168.64.0/24", "192.168.64.0"), "cidr_malformed"),
        (base.replace("192.168.64.0/24", "192.168.64.0/33"), "cidr_malformed"),
        (base.replace("192.168.64.0/24", "203.0.113.60/24"), "client_scope_not_private_ipv4"),
        (base.replace("192.168.64.0/24", "0.0.0.0/0"), "client_scope_not_private_ipv4"),
        (base.replace("192.168.64.0/24", "203.0.113.126/16"), "client_scope_not_private_ipv4"),
        (base.replace("192.168.64.0/24", "fd00::/64"), "cidr_malformed"),
        (
            base.replace(r#"["192.168.64.0/24"]"#, r#"["192.168.64.0/24","192.168.64.0/24"]"#),
            "client_scope_duplicate",
        ),
        // Schema 1 has no port scopes; schema 2 requires the key.
        (
            base.replace(r#""client_cidrs":["192.168.64.0/24"]"#, r#""client_cidrs":["192.168.64.0/24"],"port_scopes":[]"#),
            "scope_lan_fields",
        ),
        (base.replace(r#""schema":1"#, r#""schema":2"#), "scope_lan_fields"),
        (base.replace(r#""opt_in":true"#, r#""opt_in":true,"listen_port":15080"#), "scope_fields"),
        (base.replace(r#""opt_in":true"#, r#""opt_in":true,"opt_in":true"#), "json_duplicate_key"),
        (base.replace("bridge100", "bridge\\u0031\\u0030\\u0030"), "json_escape_refused"),
        (format!("{base} x"), "json_trailing_data"),
    ];
    for (text, code) in cases {
        assert_eq!(GatewayScope::parse(text.as_bytes()), Err(*code), "{text}");
    }
    let oversized = format!("{base}{}", " ".repeat(MAX_SCOPE_BYTES));
    assert_eq!(refused(&oversized), "scope_oversized");
}

#[test]
fn gateway_scope_port_scope_refusals_follow_b14() {
    let cases: &[(String, &str)] = &[
        (
            PORTS.replace(r#""port":"en8""#, r#""port":"bridge101""#),
            "port_name_invalid_or_repeated",
        ),
        (
            PORTS.replace(r#""port":"en8""#, r#""port":"en9""#),
            "port_name_invalid_or_repeated",
        ),
        (
            PORTS.replace(r#""port":"en8""#, r#""port":"ap1""#),
            "port_name_invalid_or_repeated",
        ),
        (
            PORTS.replace(r#""port":"en8""#, r#""port":"vmenet0""#),
            "port_name_invalid_or_repeated",
        ),
        (
            PORTS.replace(
                r#""port":"en8","client_cidrs":["192.168.2.0/25"]"#,
                r#""port":"en8","client_cidrs":["192.168.3.0/25"]"#,
            ),
            "port_cidr_not_in_scope",
        ),
        (
            PORTS.replace(
                r#""port":"en8","client_cidrs":["192.168.2.0/25"]"#,
                r#""port":"en8","client_cidrs":[]"#,
            ),
            "port_cidr_not_in_scope",
        ),
        (
            PORTS.replace(
                r#""port":"en9","client_cidrs":["192.168.2.128/26"]"#,
                r#""port":"en9","client_cidrs":["192.168.2.0/25"]"#,
            ),
            "port_cidrs_do_not_cover_scope",
        ),
        (
            PORTS.replace("02:00:00:00:00:01", "01:00:5e:00:00:01"),
            "source_mac_roster_malformed",
        ),
        (
            PORTS.replace("02:00:00:00:00:01", "02:00:00:00:00:0A"),
            "source_mac_roster_malformed",
        ),
        (
            PORTS.replace("02:00:00:00:00:01", "02-00-00-00-00-01"),
            "source_mac_roster_malformed",
        ),
        (
            PORTS.replace(
                r#"["02:00:00:00:00:01"]"#,
                r#"["02:00:00:00:00:01","02:00:00:00:00:01"]"#,
            ),
            "source_mac_roster_malformed",
        ),
        (
            PORTS.replace(r#","source_macs":[]"#, ""),
            "port_scope_fields",
        ),
    ];
    for (text, code) in cases {
        assert_eq!(GatewayScope::parse(text.as_bytes()), Err(*code), "{text}");
    }
    // An empty port scope list under schema 2 is the schema-1 scope (B-14).
    let empty = PORTS.replace(
        &PORTS[PORTS.find(r#""port_scopes":"#).unwrap()..PORTS.rfind("}]}").unwrap()],
        r#""port_scopes":[]"#,
    );
    assert_eq!(scope(&empty).lan.port_scopes, Some(vec![]));
}

#[test]
fn gateway_scope_values_parse_strictly() {
    let net = Ipv4Net::parse("10.0.0.0/8").unwrap();
    assert!(net.contains("10.255.0.1".parse().unwrap()));
    assert!(!net.contains("203.0.113.46".parse().unwrap()));
    assert_eq!(
        net.broadcast(),
        "10.255.255.255".parse::<Ipv4Addr>().unwrap()
    );
    let inner = Ipv4Net::parse("10.1.0.0/16").unwrap();
    assert!(inner.subnet_of(&net));
    assert!(!net.subnet_of(&inner));
    assert_eq!(Ipv4Net::parse("0.0.0.0/0").unwrap().prefix(), 0);
    for bad in [
        "10.0.0.0/",
        "/8",
        "10.0.0/8",
        "10.0.0.0.0/8",
        "+10.0.0.0/8",
        "10.0.0.256/32",
        " 10.0.0.0/8",
    ] {
        assert!(Ipv4Net::parse(bad).is_err(), "{bad}");
    }
    assert_eq!(
        MacAddr::parse("02:ab:cd:ef:01:23").unwrap().to_string(),
        "02:ab:cd:ef:01:23"
    );
    assert_eq!(MacAddr::parse("03:00:00:00:00:00"), Err("mac_not_unicast"));
    assert!(sharing_bridge("bridge100") && sharing_bridge("bridge9999"));
    assert!(
        !sharing_bridge("bridge10000") && !sharing_bridge("bridge") && !sharing_bridge("bridge-1")
    );
    assert!(ethernet_port("en0") && ethernet_port("en12") && !ethernet_port("en01"));
    assert!(
        utun_name("utun0") && utun_name("utun12") && !utun_name("utun") && !utun_name("ipsec0")
    );
}

const CAP_FIELDS: [&str; 9] = [
    "schema",
    "capture",
    "scope_sha256",
    "ip_families",
    "tcp_transport",
    "udp_transport",
    "dns_udp_transport",
    "dns_tcp_transport",
    "ipv6_policy",
];

#[test]
fn gateway_capability_is_the_macos_form_of_b14_schema() {
    let vmnet = scope(VMNET);
    let text = GatewayCapability::render(&vmnet);
    for key in CAP_FIELDS {
        assert!(text.contains(&format!("\"{key}\":")), "{key}");
    }
    let capability = GatewayCapability::parse(text.as_bytes()).unwrap();
    assert_eq!(capability.scope_sha256, VMNET_DIGEST);
    assert!(capability.binds(&vmnet));
    assert!(!capability.binds(&scope(PORTS)));
    // Every fixed value is required exactly.
    let swaps = [
        (
            "aegis_lan_gateway_capability_v1",
            "aegis_lan_gateway_capability_v2",
        ),
        ("macos_utun_route_to", "linux_tproxy"),
        (
            r#""ip_families":["ipv4"]"#,
            r#""ip_families":["ipv4","ipv6"]"#,
        ),
        (r#""ipv6_policy":"deny""#, r#""ipv6_policy":"allow""#),
        (
            r#""dns_udp_transport":"grpc_datagram_inner_tls""#,
            r#""dns_udp_transport":"native""#,
        ),
        (
            r#""tcp_transport":"grpc_stream_inner_tls""#,
            r#""tcp_transport":"native""#,
        ),
        (VMNET_DIGEST, &VMNET_DIGEST.to_uppercase()),
        (VMNET_DIGEST, &VMNET_DIGEST[..63]),
    ];
    for (from, to) in swaps {
        let changed = text.replacen(from, to, 1);
        assert_ne!(changed, text);
        assert_eq!(
            GatewayCapability::parse(changed.as_bytes()),
            Err("capability_incomplete_or_unsafe"),
            "{to}"
        );
    }
}

#[test]
fn gateway_capability_refuses_the_linux_form_and_extra_fields() {
    // B-14's Linux capability (aegis-core/src/gateway_capability.rs test
    // value): `listen_port`, no `capture`.
    let linux = format!(
        r#"{{"schema":"aegis_lan_gateway_capability_v1","scope_sha256":"{LINUX_SAME_LAN_DIGEST}","listen_port":15080,"ip_families":["ipv4"],"tcp_transport":"grpc_stream_inner_tls","udp_transport":"grpc_datagram_inner_tls","dns_udp_transport":"grpc_datagram_inner_tls","dns_tcp_transport":"grpc_stream_inner_tls","ipv6_policy":"deny"}}"#
    );
    assert_eq!(
        GatewayCapability::parse(linux.as_bytes()),
        Err("capability_fields")
    );
    let ours = GatewayCapability::render(&scope(VMNET));
    let extra = ours.replacen('{', r#"{"listen_port":15080,"#, 1);
    assert_eq!(
        GatewayCapability::parse(extra.as_bytes()),
        Err("capability_fields")
    );
    let missing = ours.replacen(r#""ipv6_policy":"deny","#, "", 1);
    assert_eq!(
        GatewayCapability::parse(missing.as_bytes()),
        Err("capability_fields")
    );
}

#[test]
fn gateway_authority_follows_owner_decision_d2() {
    let vmnet = scope(VMNET);
    let bound = GatewayCapability::parse(GatewayCapability::render(&vmnet).as_bytes()).unwrap();
    let foreign =
        GatewayCapability::parse(GatewayCapability::render(&scope(PORTS)).as_bytes()).unwrap();
    use AuthorityPolicy::*;
    assert_eq!(
        admit_authority(&vmnet, None, LocalOptInAllowed),
        Ok(Authority::LocalAdministrator)
    );
    assert_eq!(
        admit_authority(&vmnet, None, SignedRequired),
        Err("capability_required")
    );
    for policy in [LocalOptInAllowed, SignedRequired] {
        assert_eq!(
            admit_authority(&vmnet, Some(&bound), policy),
            Ok(Authority::IssuerSigned)
        );
        // A capability that does not bind never degrades to local opt-in.
        assert_eq!(
            admit_authority(&vmnet, Some(&foreign), policy),
            Err("capability_scope_mismatch")
        );
    }
    assert!(!Authority::LocalAdministrator.acceptance_eligible());
    assert!(Authority::IssuerSigned.acceptance_eligible());
    assert_eq!(BUILD_AUTHORITY_POLICY, LocalOptInAllowed);
}

#[test]
fn gateway_os_builds_are_an_explicit_kernel_allowlist() {
    assert_eq!(kernel_build_admitted("25D2128"), Ok(BuildStatus::Candidate));
    assert_eq!(kernel_build_admitted("25F84"), Ok(BuildStatus::Candidate));
    // The product build of a background security update is not the key.
    assert_eq!(
        kernel_build_admitted("25D771280a"),
        Err("os_build_not_allowlisted")
    );
    for other in ["", "25F8", "25F84 ", "23A344", "24A335"] {
        assert_eq!(
            kernel_build_admitted(other),
            Err("os_build_not_allowlisted")
        );
    }
    // No build is marked Tested before its P2 and MA receipts exist.
    assert!(GATEWAY_KERNEL_BUILDS
        .iter()
        .all(|(_, status)| *status == BuildStatus::Candidate));
}

fn bridge(ipv4: &[(&str, u8)]) -> InterfaceView {
    InterfaceView {
        name: "bridge100".into(),
        index: 23,
        up: true,
        ipv4: ipv4.iter().map(|(a, p)| (a.parse().unwrap(), *p)).collect(),
        members: vec!["vmenet0".into()],
    }
}

#[test]
fn gateway_live_admission_matrix() {
    let vmnet = scope(VMNET);
    let good = bridge(&[("192.168.64.1", 24)]);
    let generation = admit_live(&vmnet, Some(&good), Some("en7")).unwrap();
    assert_eq!(generation.key(), "bridge100:23:192.168.64.1/24");
    assert_eq!(
        generation.subnet,
        Ipv4Net::parse("192.168.64.0/24").unwrap()
    );
    let mut down = good.clone();
    down.up = false;
    let mut renamed = good.clone();
    renamed.name = "bridge101".into();
    let cases: Vec<(Option<InterfaceView>, Option<&str>, &str)> = vec![
        (None, Some("en7"), "lan_interface_absent"),
        (Some(renamed), Some("en7"), "lan_interface_mismatch"),
        (
            Some(good.clone()),
            Some("bridge100"),
            "lan_interface_is_primary",
        ),
        (Some(down), Some("en7"), "lan_interface_down"),
        (
            Some(bridge(&[])),
            None,
            "lan_interface_needs_one_ipv4_subnet",
        ),
        (
            Some(bridge(&[("192.168.64.1", 24), ("192.168.65.1", 24)])),
            None,
            "lan_interface_needs_one_ipv4_subnet",
        ),
        (
            Some(bridge(&[("192.168.64.1", 31)])),
            None,
            "lan_subnet_prefix_unsupported",
        ),
        (
            Some(bridge(&[("192.168.64.1", 8)])),
            None,
            "lan_subnet_prefix_unsupported",
        ),
        (
            Some(bridge(&[("100.64.0.1", 24)])),
            None,
            "lan_subnet_not_private",
        ),
        (
            Some(bridge(&[("192.168.64.0", 24)])),
            None,
            "lan_address_not_host",
        ),
        (
            Some(bridge(&[("192.168.64.129", 25)])),
            None,
            "client_scope_outside_lan_subnet",
        ),
        (
            Some(bridge(&[("192.168.65.1", 24)])),
            None,
            "client_scope_outside_lan_subnet",
        ),
    ];
    for (view, primary, code) in cases {
        assert_eq!(
            admit_live(&vmnet, view.as_ref(), primary),
            Err(code),
            "{view:?}"
        );
    }
    // A /16 bridge contains the /24 client scope.
    assert!(admit_live(&vmnet, Some(&bridge(&[("192.168.0.1", 16)])), None).is_ok());
}

#[test]
fn gateway_live_admission_requires_port_scopes_to_be_members() {
    let ports = scope(PORTS);
    let mut view = bridge(&[("192.168.2.1", 24)]);
    view.name = "bridge101".into();
    view.members = vec!["en8".into()];
    assert_eq!(
        admit_live(&ports, Some(&view), None),
        Err("port_not_a_bridge_member")
    );
    view.members.push("en9".into());
    assert!(admit_live(&ports, Some(&view), None).is_ok());
}

#[test]
fn gateway_client_source_excludes_the_lan_own_addresses() {
    let vmnet = scope(VMNET);
    let lan = admit_live(&vmnet, Some(&bridge(&[("192.168.64.1", 24)])), None).unwrap();
    let clients = &vmnet.lan.client_cidrs;
    let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
    assert!(client_source(clients, &lan, ip("192.168.64.2")));
    assert!(client_source(clients, &lan, ip("192.168.64.254")));
    for own in [
        "192.168.64.1",
        "192.168.64.0",
        "192.168.64.255",
        "192.168.65.2",
        "198.19.255.1",
    ] {
        assert!(!client_source(clients, &lan, ip(own)), "{own}");
    }
}
