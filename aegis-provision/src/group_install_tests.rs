use super::HostsFile;

const ONE: &str = r#"{"servers": [{
  "server_id": "relay-a", "host": "192.0.2.10", "user": "root",
  "identity_file": "/tmp/k", "fingerprint": "SHA256:abc",
  "listen": "0.0.0.0:24431", "advertise": "192.0.2.10:24431",
  "outer_name": "a.example", "inner_name": "relay-a.group"
}]}"#;

#[test]
fn group_hosts_file_reads_one_server_with_default_port() {
    let hosts: HostsFile = serde_json::from_str(ONE).unwrap();
    assert_eq!(hosts.servers.len(), 1);
    assert_eq!(hosts.servers[0].port, 22);
    assert_eq!(
        hosts.servers[0].advertise.unwrap().to_string(),
        "192.0.2.10:24431"
    );
}

#[test]
fn group_hosts_file_refuses_unknown_fields() {
    let extra = ONE.replace("\"user\"", "\"password\": \"x\", \"user\"");
    assert!(serde_json::from_str::<HostsFile>(&extra).is_err());
}

#[test]
fn group_stage_takes_only_a_mktemp_path() {
    use super::script::parse_stage;
    assert_eq!(
        parse_stage("1000 /tmp/aegis-group-stage.Ab3dE5gH7j\n"),
        Some((1000, "/tmp/aegis-group-stage.Ab3dE5gH7j".to_owned()))
    );
    assert_eq!(parse_stage("0 /tmp/aegis-group-stage.short"), None);
    assert_eq!(
        parse_stage("0 /tmp/x/../aegis-group-stage.Ab3dE5gH7j"),
        None
    );
    assert_eq!(parse_stage("0 /tmp/aegis-group-stage.Ab3dE5gH7j/x"), None);
    assert_eq!(parse_stage("root /tmp/aegis-group-stage.Ab3dE5gH7j"), None);
}

#[test]
fn group_prepare_script_guards_stage_and_opens_one_firewall() {
    let hosts: HostsFile = serde_json::from_str(ONE).unwrap();
    let server = super::VerifiedServer {
        binary: Vec::new(),
        sha256: "ab".repeat(32),
        arch: "x86_64".into(),
        build: 7,
    };
    let text = super::script::prepare(
        "group-1",
        &hosts.servers[0],
        &server,
        "/tmp/aegis-group-stage.Ab3dE5gH7j",
        1000,
    )
    .unwrap();
    assert!(text.contains("test ! -L \"$S\""));
    assert!(text.contains("stat -c %u \"$S\")\" = 1000"));
    assert!(text.contains("test -f \"$S/aegis-server\" && test ! -L \"$S/aegis-server\""));
    // The binary runs only from /opt, after its sha256 is checked there.
    let check = text.find("sha256sum -c").unwrap();
    let first_run = text
        .find("/opt/aegis-group/bin/aegis-server installer-group")
        .unwrap();
    assert!(check < first_run);
    assert!(!text.contains("\"$S/aegis-server\" installer-group"));
    // A failure after the clean check undoes the half install.
    let clean = text
        .find("/etc/aegis-group /etc/aegis-own /opt/aegis-group")
        .unwrap();
    let trap = text.find("trap undo EXIT").unwrap();
    let user = text.find("useradd").unwrap();
    assert!(clean < trap && trap < user);
    for firewall in [
        "for p in 24431/tcp 24431/udp",
        "ufw allow \"$p\"",
        "--add-port=\"$p\"",
        "udp dport 24431 accept comment",
    ] {
        assert!(text.contains(firewall), "{firewall}");
    }
}

#[test]
fn group_list_files_accept_only_fleet_ca_names() {
    assert!(super::ca_name_ok(&format!(
        "fleet-ca-{}.pem",
        "a".repeat(64)
    )));
    assert!(!super::ca_name_ok("fleet-ca-../x.pem"));
    assert!(!super::ca_name_ok(&format!(
        "fleet-ca-{}.pem",
        "g".repeat(64)
    )));
}

#[test]
fn group_failure_reason_keeps_the_cause_before_the_undo_line() {
    let stderr = b"/opt/aegis-group/bin/aegis-server: version `GLIBC_2.39' not found\n\nthe install on this host was undone\n";
    let reason = super::failure_reason(stderr);
    assert!(reason.contains("GLIBC_2.39"));
    assert!(reason.ends_with("the install on this host was undone"));
    assert_eq!(super::failure_reason(b""), "");
}
