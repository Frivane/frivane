use super::*;

#[test]
fn installer_g1_retained_gate_precedes_ordinary_mutations() {
    let source = include_str!("install.rs");
    let body = source
        .split_once("async fn drive(")
        .expect("drive")
        .1
        .split_once("\nfn plan_decision(")
        .expect("drive end")
        .0;
    let start = body
        .find("if let Some(checked) = &checked_update {")
        .expect("early gate branch");
    let tail = &body[start..];
    let gate = &tail[..tail.find("\n    }").expect("gate branch end")];
    assert!(gate.contains("session.upload(&binary, \"0700\", &package.server)"));
    let rpc = gate.find("run_remote(").expect("early gate RPC");
    for operand in [
        "\"preflight\".into()",
        "\"admit\".into()",
        "binary.clone()",
        "package.manifest.server_sha256.clone()",
        "package.manifest.arch.clone()",
        "advertise.to_string()",
        "checked.bundle_digest.clone()",
    ] {
        assert!(
            gate[rpc..].contains(operand),
            "missing gate input: {operand}"
        );
    }
    let call = start + rpc;
    assert!(body.find("update_precheck::prepare(").expect("H check") < start);
    assert!(
        call < body
            .find("if plan != Plan::Reuse && !facts.nft")
            .expect("firewall stage")
    );
    assert!(
        call < body
            .find("package_guard::prepare(")
            .expect("package reservation")
    );
}

#[test]
fn remove_retains_bounded_firewall_warnings() {
    let payload = serde_json::json!({"warnings": ["no admin allow 443/tcp", 42]});
    assert_eq!(removal_warnings(&payload), vec!["no admin allow 443/tcp"]);
    assert!(removal_warnings(&serde_json::json!({"ok": true})).is_empty());
}

#[test]
fn result_file_omits_the_invitation() {
    let directory = tempfile::tempdir().unwrap();
    let invitation = SecretString::new("invite-token-value".into());
    let outcome = Outcome {
        fingerprint: "SHA256:abc".into(),
        device_id: "own-test".into(),
        digest: "aa".into(),
        advertise: "10.97.0.1".into(),
        relay_port: 443,
        enroll_port: 9445,
        product_mode: "socks-only".into(),
        decision: "install".into(),
        carriers: "tcp-only".into(),
        macos_packet: false,
        profile: b"{}".to_vec(),
        ca_pem: b"ca".to_vec(),
        invitation,
        completion_warning: None,
    };
    assert!(!format!("{outcome:?}").contains("invite-token-value"));
    write_outcome(directory.path(), &outcome).unwrap();
    let result = fs::read_to_string(directory.path().join("result.json")).unwrap();
    assert!(!result.contains("invite-token-value"));
    let stored = fs::read_to_string(directory.path().join("invitation")).unwrap();
    assert_eq!(stored, "invite-token-value");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(directory.path().join("invitation"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn the_lab_fault_is_not_sent_without_the_lab_flag() {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut request = InstallRequest {
        host: "10.97.0.1".into(),
        port: 22,
        user: "root".into(),
        password: None,
        identity_pem: None,
        passphrase: None,
        fingerprint: None,
        confirm_host_key: None,
        packages: OfferedPackages::One(Vec::new()),
        verify_key: [0; 32],
        device_id: "own-test".into(),
        product_mode: ProductMode::FullWideTun,
        relay_port: 443,
        enroll_port: 9445,
        advertise: None,
        lang: Lang::En,
        existing: ExistingIntent::Ask,
        choose_existing: None,
        on_progress: None,
        lab_fault: Some("after-units".into()),
        invite_only: false,
        adopt_legacy_package_state: false,
        device_name: None,
        carriers: None,
        cancel: None,
    };
    std::env::remove_var("AEGIS_OWN_LAB");
    assert!(lab_fault_to_send(&request).is_none());
    std::env::set_var("AEGIS_OWN_LAB", "0");
    assert!(lab_fault_to_send(&request).is_none());
    std::env::set_var("AEGIS_OWN_LAB", "1");
    assert_eq!(lab_fault_to_send(&request), Some("after-units"));
    request.lab_fault = Some("authority-silent".into());
    assert_eq!(lab_fault_to_send(&request), Some("authority-silent"));
    request.lab_fault = Some("between-restarts".into());
    assert_eq!(lab_fault_to_send(&request), Some("between-restarts"));
    request.lab_fault = Some("hold-before-restart".into());
    assert_eq!(lab_fault_to_send(&request), Some("hold-before-restart"));
    request.lab_fault = Some("other".into());
    assert!(lab_fault_to_send(&request).is_none());
    request.lab_fault = None;
    assert!(lab_fault_to_send(&request).is_none());
    std::env::remove_var("AEGIS_OWN_LAB");
}

#[test]
fn the_materials_run_id_is_required_and_sent_with_commit() {
    let id = "0123456789abcdef0123456789abcdef";
    let materials = serde_json::json!({"ok": true, "ca_pem_b64": "", "run_id": id});
    assert_eq!(materials_run_id(&materials, Lang::En).unwrap(), id);
    for bad in [
        serde_json::json!({"ok": true}),
        serde_json::json!({"run_id": ""}),
        serde_json::json!({"run_id": "0123456789ABCDEF0123456789ABCDEF"}),
        serde_json::json!({"run_id": "../etc/passwd"}),
        serde_json::json!({"run_id": 7}),
    ] {
        assert_eq!(
            materials_run_id(&bad, Lang::En).unwrap_err().code,
            ErrorCode::RemoteFailed
        );
    }
    let request = InstallRequest {
        host: "10.97.0.1".into(),
        port: 2222,
        user: "root".into(),
        password: None,
        identity_pem: None,
        passphrase: None,
        fingerprint: None,
        confirm_host_key: None,
        packages: OfferedPackages::One(Vec::new()),
        verify_key: [0; 32],
        device_id: "own-test".into(),
        product_mode: ProductMode::SocksOnly,
        relay_port: 443,
        enroll_port: 9445,
        advertise: None,
        lang: Lang::En,
        existing: ExistingIntent::Ask,
        choose_existing: None,
        on_progress: None,
        lab_fault: None,
        invite_only: false,
        adopt_legacy_package_state: false,
        device_name: None,
        carriers: None,
        cancel: None,
    };
    let advertise = "10.97.0.1".parse().unwrap();
    let body = commit_body(
        &request,
        &"ab".repeat(32),
        "aegis-device-registry-v2",
        advertise,
        "update",
        "own-test",
        "digest",
        b"{}",
        id,
    );
    assert_eq!(body["run_id"], id);
    assert_eq!(body["decision"], "update");
    assert_eq!(body["ssh_port"], 2222);
    let reuse = commit_body(
        &request,
        &"ab".repeat(32),
        "aegis-device-registry-v2",
        advertise,
        "reuse",
        "own-test",
        "",
        b"",
        "",
    );
    assert!(reuse.get("run_id").is_none());
}

#[test]
fn a_commit_that_timed_out_or_went_silent_says_the_server_may_still_finish() {
    for silent in [
        ProvisionError::new(ErrorCode::RemoteFailed, "timeout", Lang::Ru),
        ProvisionError::new(ErrorCode::RemoteFailed, "", Lang::Ru),
        ProvisionError::new(
            ErrorCode::RemoteFailed,
            r#"{"progress":"firewall"}{"progress":"services"}"#,
            Lang::Ru,
        ),
        ProvisionError::new(
            ErrorCode::RemoteFailed,
            r#"{"progress": "firewall"}{"progress": "services"}"#,
            Lang::Ru,
        ),
    ] {
        let mapped = commit_outcome_unknown(silent, Lang::Ru);
        assert_eq!(mapped.code, ErrorCode::CommitTimeout);
        assert!(mapped.to_string().contains("10 минут"));
    }
    for typed in [
        ProvisionError::new(ErrorCode::RemoteFailed, "command_failed", Lang::En),
        ProvisionError::new(ErrorCode::Busy, "", Lang::En),
        ProvisionError::new(ErrorCode::UfwSshNotAllowed, "timeout", Lang::En),
    ] {
        let code = typed.code;
        assert_eq!(commit_outcome_unknown(typed, Lang::En).code, code);
    }
    assert_eq!(
        ErrorCode::parse("commit_timeout"),
        Some(ErrorCode::CommitTimeout)
    );
}

fn probe_facts(existing: Option<ExistingKind>, sudo: SudoMode, uid: u32) -> Facts {
    serde_json::from_value::<Facts>(serde_json::json!({
        "arch": "x86_64", "existing": null, "free_bytes": 1u64 << 32, "iptables": false,
        "listening_tcp": [22], "nft": true, "openssl": true, "os_id": "ubuntu",
        "os_version": "22.04", "python3": true, "sudo": "root", "open_journal": false,
        "systemd": true, "uid": 0
    }))
    .map(|mut facts| {
        facts.existing = existing;
        facts.sudo = sudo;
        facts.uid = uid;
        facts
    })
    .unwrap()
}

#[test]
fn a_new_server_offers_quic_and_an_update_keeps_the_installed_carriers() {
    let own = |quic, macos_packet| {
        probe_facts(
            Some(ExistingKind::Own {
                binary_sha256: "ab".repeat(32),
                profile_sha256: "cd".repeat(32),
                product_mode: "full-wide-tun".into(),
                quic,
                macos_packet,
                relay_port: Some(443),
            }),
            SudoMode::Root,
            0,
        )
    };
    let offer = |carriers, macos_packet| ProfileOffer {
        carriers,
        macos_packet,
    };
    let fresh = probe_facts(None, SudoMode::Root, 0);
    // A new server: enrolled QUIC and the macOS packet section.
    assert_eq!(
        resolve_offer(None, "install", &fresh),
        offer(Carriers::Quic, true)
    );
    // An update keeps the profile digest its devices renew against: the
    // carriers and the section exactly as installed.
    for (quic, macos_packet) in [(false, false), (true, false), (false, true), (true, true)] {
        let carriers = if quic {
            Carriers::Quic
        } else {
            Carriers::TcpOnly
        };
        assert_eq!(
            resolve_offer(None, "update", &own(quic, macos_packet)),
            offer(carriers, macos_packet)
        );
    }
    // A partial or rolled-back server is installed again.
    let partial = probe_facts(Some(ExistingKind::Partial), SudoMode::Root, 0);
    assert_eq!(
        resolve_offer(None, "install", &partial),
        offer(Carriers::Quic, true)
    );
    // Explicit choice selects a fresh offer, not an update migration.
    assert_eq!(
        resolve_offer(Some(Carriers::TcpOnly), "install", &fresh),
        offer(Carriers::TcpOnly, true)
    );
    assert_eq!(
        resolve_offer(Some(Carriers::Quic), "update", &own(false, false)),
        offer(Carriers::TcpOnly, false)
    );
    assert_eq!(
        resolve_offer(Some(Carriers::TcpOnly), "update", &own(false, false)),
        offer(Carriers::TcpOnly, false)
    );
    // Facts from an installer before QUIC carry no `quic`: TCP only.
    let old: ExistingKind = serde_json::from_value(serde_json::json!({
        "kind": "own", "binary_sha256": "ab", "profile_sha256": "cd",
        "product_mode": "full-wide-tun"
    }))
    .unwrap();
    assert!(matches!(
        old,
        ExistingKind::Own {
            quic: false,
            macos_packet: false,
            ..
        }
    ));
    let new: ExistingKind = serde_json::from_value(serde_json::json!({
        "kind": "own", "binary_sha256": "ab", "profile_sha256": "cd",
        "product_mode": "full-wide-tun", "quic": true, "macos_packet": true
    }))
    .unwrap();
    assert!(matches!(
        new,
        ExistingKind::Own {
            quic: true,
            macos_packet: true,
            ..
        }
    ));
}

/// The UDP check runs on the profile this run will write: a TCP-only
/// update of a QUIC-less server never asks for UDP 443.
#[test]
fn the_udp_check_follows_the_resolved_offer() {
    let mut busy = probe_facts(None, SudoMode::Root, 0);
    busy.listening_udp = vec![443];
    let carriers = resolve_offer(None, "install", &busy).carriers;
    assert_eq!(
        preflight::require_quic_port_free(&busy, 443, carriers, Lang::En)
            .unwrap_err()
            .code,
        ErrorCode::UdpPortBusy
    );
    let carriers = resolve_offer(Some(Carriers::TcpOnly), "install", &busy).carriers;
    assert!(preflight::require_quic_port_free(&busy, 443, carriers, Lang::En).is_ok());
    busy.existing = Some(ExistingKind::Own {
        binary_sha256: "ab".repeat(32),
        profile_sha256: "cd".repeat(32),
        product_mode: "full-wide-tun".into(),
        quic: false,
        macos_packet: false,
        relay_port: Some(443),
    });
    let carriers = resolve_offer(None, "update", &busy).carriers;
    assert!(preflight::require_quic_port_free(&busy, 443, carriers, Lang::En).is_ok());
    // An update of a QUIC server that moves its relay port: the relay
    // holds only the old UDP port; a stranger on the new one is refused
    // before anything is written.
    busy.existing = Some(ExistingKind::Own {
        binary_sha256: "ab".repeat(32),
        profile_sha256: "cd".repeat(32),
        product_mode: "full-wide-tun".into(),
        quic: true,
        macos_packet: true,
        relay_port: Some(443),
    });
    busy.listening_udp = vec![443, 8443];
    let carriers = resolve_offer(None, "update", &busy).carriers;
    assert_eq!(carriers, Carriers::Quic);
    assert!(preflight::require_quic_port_free(&busy, 443, carriers, Lang::En).is_ok());
    assert_eq!(
        preflight::require_quic_port_free(&busy, 8443, carriers, Lang::En)
            .unwrap_err()
            .code,
        ErrorCode::UdpPortBusy
    );
    assert_eq!(plan_decision(Plan::RollbackThenInstall), "install");
    assert_eq!(plan_decision(Plan::Update), "update");
    assert_eq!(plan_decision(Plan::Reuse), "reuse");
}

#[test]
fn an_unreadable_state_dir_reruns_the_facts_under_sudo() {
    let blind = Some(ExistingKind::NeedsPrivilegedProbe);
    // Readable: no second probe.
    let normal = probe_facts(None, SudoMode::Passwordless, 1000);
    assert_eq!(
        privileged_facts_mode(&normal, false, Lang::En).unwrap(),
        None
    );
    // Unreadable: rerun with the admin's own sudo, after the password check.
    for (sudo, password, expected) in [
        (SudoMode::Passwordless, false, SudoMode::Passwordless),
        (SudoMode::NeedsPassword, true, SudoMode::NeedsPassword),
    ] {
        let facts = probe_facts(blind.clone(), sudo, 1000);
        assert_eq!(
            privileged_facts_mode(&facts, password, Lang::En).unwrap(),
            Some(expected)
        );
    }
    // No sudo stays a clear typed refusal.
    for (sudo, password, code) in [
        (SudoMode::No, true, ErrorCode::SudoRequired),
        (
            SudoMode::NeedsPassword,
            false,
            ErrorCode::SudoPasswordRequired,
        ),
        (SudoMode::Root, true, ErrorCode::RemoteFailed),
    ] {
        let facts = probe_facts(blind.clone(), sudo, 1000);
        assert_eq!(
            privileged_facts_mode(&facts, password, Lang::En)
                .unwrap_err()
                .code,
            code
        );
    }
    // The privileged facts decide what is installed; the admin's own sudo
    // mode and uid still decide how later commands run.
    let own = Some(ExistingKind::Own {
        binary_sha256: "ab".repeat(32),
        profile_sha256: String::new(),
        product_mode: String::new(),
        quic: false,
        macos_packet: false,
        relay_port: None,
    });
    let unprivileged = probe_facts(blind.clone(), SudoMode::NeedsPassword, 1000);
    let merged = merge_privileged_facts(
        &unprivileged,
        probe_facts(own.clone(), SudoMode::Root, 0),
        Lang::En,
    )
    .unwrap();
    assert_eq!(merged.existing, own);
    assert_eq!(merged.sudo, SudoMode::NeedsPassword);
    assert_eq!(merged.uid, 1000);
    assert_eq!(
        merge_privileged_facts(
            &unprivileged,
            probe_facts(blind, SudoMode::Root, 0),
            Lang::En
        )
        .unwrap_err()
        .code,
        ErrorCode::RemoteFailed
    );
}

#[test]
fn a_hostname_is_dialed_at_the_single_resolved_address() {
    let resolved = "203.0.113.9".parse().unwrap();
    assert_eq!(ssh_dial_host("vps.example", resolved), "203.0.113.9");
    assert_eq!(ssh_dial_host("198.51.100.4", resolved), "198.51.100.4");
}

#[test]
fn the_installer_self_test_rejects_a_swapped_binary_and_a_hidden_ssh_port() {
    let status = std::process::Command::new("python3")
        .args(["-I", "-B", "installer/install-own-server.py", "self-test"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("python3");
    assert!(status.success());
}

#[test]
fn uname_text_is_the_machine_name_and_garbage_is_refused() {
    assert_eq!(machine_from_uname(b"amd64\n", Lang::En).unwrap(), "amd64");
    assert_eq!(machine_from_uname(b"arm64\n", Lang::En).unwrap(), "arm64");
    assert_eq!(machine_from_uname(b"x86_64\n", Lang::En).unwrap(), "x86_64");
    assert_eq!(
        machine_from_uname(b"aarch64\n", Lang::En).unwrap(),
        "aarch64"
    );
    assert_eq!(
        machine_from_uname(b"\n", Lang::En).unwrap_err().code,
        ErrorCode::ArchUnsupported
    );
    assert_eq!(
        machine_from_uname(b"x86_64; rm -rf /\n", Lang::En)
            .unwrap_err()
            .code,
        ErrorCode::ArchUnsupported
    );
}

#[test]
fn a_user_outside_sudoers_is_not_a_wrong_password() {
    let missing = sudo_probe_status(
        1,
        b"nosudo is not in the sudoers file. This incident will be reported.\n",
        "s3cret-value",
        Lang::En,
    )
    .unwrap_err();
    assert_eq!(missing.code, ErrorCode::SudoRequired);
    assert!(!missing.to_string().contains("s3cret-value"));
    let wrong = sudo_probe_status(1, b"Sorry, try again.\n", "s3cret-value", Lang::En).unwrap_err();
    assert_eq!(wrong.code, ErrorCode::SudoFailed);
}

#[test]
fn a_raised_cancel_flag_stops_before_the_next_stage() {
    let request = bare_request(Some(Arc::new(AtomicBool::new(true))));
    let error = cancelled(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::ExistingCancelled);
    assert_eq!(error.to_string(), "Installation cancelled.");
    let quiet = bare_request(Some(Arc::new(AtomicBool::new(false))));
    assert!(cancelled(&quiet).is_ok());
    assert!(cancelled(&bare_request(None)).is_ok());
}

fn bare_request(cancel: Option<Arc<AtomicBool>>) -> InstallRequest {
    InstallRequest {
        host: "203.0.113.10".into(),
        port: 22,
        user: "root".into(),
        password: None,
        identity_pem: None,
        passphrase: None,
        fingerprint: None,
        confirm_host_key: None,
        packages: OfferedPackages::One(Vec::new()),
        verify_key: [0; 32],
        device_id: String::new(),
        product_mode: ProductMode::FullWideTun,
        relay_port: 443,
        enroll_port: 9445,
        advertise: None,
        lang: Lang::En,
        existing: ExistingIntent::Ask,
        choose_existing: None,
        on_progress: None,
        lab_fault: None,
        invite_only: false,
        adopt_legacy_package_state: false,
        device_name: None,
        carriers: None,
        cancel,
    }
}

#[test]
fn reuse_does_not_announce_installing() {
    assert_eq!(materials_stage("reuse"), None);
    assert_eq!(materials_stage("install"), Some(Stage::Installing));
    assert_eq!(materials_stage("update"), Some(Stage::Installing));
}

#[test]
fn ownserver_os09_remote_guard_uses_signed_rust_binary() {
    let binary = "/tmp/aegis-own-stage-x/aegis-server";
    let digest = "ab".repeat(32);
    let mut request = bare_request(None);
    let prepare = |request: &InstallRequest| {
        package_guard::prepare_command(binary, &digest, request, "host;exit").unwrap()
    };
    let guard = prepare(&request);
    assert!(guard.contains(
        "'package-prepare' '--manifest-file' '/tmp/aegis-own-stage-x/aegis-server.manifest'"
    ));
    assert!(guard.contains("'--preserve-advertise' 'host;exit' '--preserve-relay-port' '443'"));
    assert!(
        guard.contains("'--preserve-enroll-port' '9445' '--preserve-product-mode' 'full-wide-tun'")
    );
    assert!(!guard.contains("--adopt-legacy"));
    request.adopt_legacy_package_state = true;
    assert!(prepare(&request).contains("'--adopt-legacy'"));
    let probe = firewall_probe::probe_command(binary, &digest).unwrap();
    assert!(probe.ends_with("'own-server' 'host-firewall'"));
    for command in [guard, probe] {
        assert!(command.contains(&format!("verify-server '{binary}' '{digest}' 'own-server'")));
        assert!(command.contains("mktemp -d /root/"));
        assert!(command.contains("0:700"));
        assert!(command.contains("iflag=nofollow"));
        let copy = command.find("dd if=").unwrap();
        let hash = command.find("sha256sum").unwrap();
        let compare = command.find("!= \"$expected\"").unwrap();
        let run = command.find("\"$copy\" \"$@\"").unwrap();
        assert!(copy < hash && hash < compare && compare < run);
        assert_eq!(
            command.matches(binary).count(),
            if command.contains("package-prepare") {
                2
            } else {
                1
            }
        );
        assert!(!command.contains("python"));
    }
    assert!(firewall_probe::probe_command("bad'path", &digest).is_err());
}

#[test]
fn retained_candidate_uses_private_temp_after_sudo() {
    for args in [
        vec!["preflight".into(), "admit".into()],
        vec!["materials".into()],
    ] {
        let prepared = ssh::privileged(
            SudoMode::Passwordless,
            "/tmp/stage/install.py",
            &"ab".repeat(32),
            &args,
            None,
            b"",
            false,
        )
        .unwrap();
        assert!(prepared
            .command
            .starts_with("'sudo' '-n' '--' 'env' 'TMPDIR=/root' 'python3'"));
    }
}
