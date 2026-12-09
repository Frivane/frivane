use super::*;

#[test]
fn activation_reports_the_system_settings_wait_as_it_happens() {
    let mut fake = Fake::new(vec![(
        "request-activation",
        failed_run(
            14,
            "activation_result=timeout_awaiting_approval exit_code=14 will_complete_after_reboot=false needs_user_approval=true replacement_decision=none tunnel_ready=unknown\n",
            "System Settings approval required; no automatic approval. Waiting at most 120s.\n",
        ),
    )]);
    let mut prompted = 0;
    let outcome = activate(&mut fake, &mut || prompted += 1);
    assert_eq!(prompted, 1);
    assert!(!outcome.ok && outcome.approval_needed);
    assert!(outcome.message.contains("System Settings"));
    let mut fake = Fake::new(vec![(
        "request-activation",
        ok_run("activation_result=completed exit_code=0 will_complete_after_reboot=false needs_user_approval=false replacement_decision=none tunnel_ready=unknown\n"),
    )]);
    let outcome = activate(&mut fake, &mut || panic!("no approval asked"));
    assert!(outcome.ok && !outcome.approval_needed);

    let mut fake = Fake::new(vec![(
        "request-activation",
        failed_run(
            15,
            "activation_result=completed exit_code=15 needs_user_approval=false provider_service_ready=false\n",
            "",
        ),
    )]);
    let outcome = activate(&mut fake, &mut || panic!("no approval asked"));
    assert!(!outcome.ok && !outcome.approval_needed);
    assert!(outcome.message.contains("Restart the Mac"));
    assert!(outcome.message.contains("Finish Setup again"));

    let mut older = Fake::new(vec![(
        "request-activation",
        failed_run(
            15,
            "activation_result=completed exit_code=15 needs_user_approval=false provider_service_error=stale_aegis_provider provider_service_ready=false\n",
            "",
        ),
    )]);
    let outcome = activate(&mut older, &mut || panic!("no approval asked"));
    assert!(!outcome.ok);
    assert!(outcome.message.contains("Restart the Mac"));
    assert!(!outcome.message.contains("does not replace"));

    let mut foreign = Fake::new(vec![(
        "request-activation",
        failed_run(
            15,
            "activation_result=completed exit_code=15 needs_user_approval=false provider_service_error=peer_requirement_unsatisfied provider_service_ready=false\n",
            "",
        ),
    )]);
    let outcome = activate(&mut foreign, &mut || panic!("no approval asked"));
    assert!(!outcome.ok);
    assert!(outcome.message.contains("does not replace"));
    assert!(!outcome.message.contains("Restart the Mac"));
}

#[test]
fn import_results_follow_the_host_exit_codes() {
    let dir = Path::new("/Users/someone/aegis-enroll");
    let mut fake = Fake::new(vec![(
        "import",
        ok_run("import_result=committed manifest_match=true committed_files=11\n"),
    )]);
    assert!(import(&mut fake, dir, false).ok);
    assert_eq!(
        fake.calls[0],
        vec!["--import".to_owned(), dir.to_string_lossy().into_owned()]
    );
    let mut fake = Fake::new(vec![(
        "import --remove-source",
        failed_run(
            66,
            "import_result=not_sent\n",
            "import_source_not_private\n",
        ),
    )]);
    let outcome = import(&mut fake, dir, true);
    assert!(!outcome.ok);
    assert!(outcome.message.contains("Get Info"));
    let mut fake = Fake::new(vec![(
        "import",
        failed_run(
            73,
            "import_result=committed\n",
            "import_source_not_removed\n",
        ),
    )]);
    assert!(import(&mut fake, dir, false).ok);
}

#[test]
fn a_full_refresh_reads_every_fact_read_only() {
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 3)])),
        (
            "status",
            ok_run(&json(&Reply::Status(StatusReport {
                session_phase: "ready".into(),
                session_refusal: None,
            }))),
        ),
        ("ping", ping(true)),
        (
            "cert-status",
            ok_run(&json(&Reply::CertStatus(CertStatusReport {
                state: "valid".into(),
                not_before: Some(1),
                not_after: Some(2_000_000_000),
                renew_at: Some(1_900_000_000),
                attempts: 0,
                last_attempt_at: None,
                next_attempt_at: None,
                last_failure: None,
                failing_since: None,
                check: None,
            }))),
        ),
        ("filter-status", filter("ok", 0, "guarding")),
    ]);
    fake.extension = ok_run(
        "*\t*\tABCDE12345\tdev.aegis.macos.PacketTunnel (0.1.0/39)\tFrivane\t[activated enabled]\n",
    );
    let mut obs = Observation {
        approval_requested: true,
        ..Observation::default()
    };
    let events = refresh(&mut fake, &mut obs, true, 1_800_000_000);
    assert!(events.is_empty(), "{events:?}");
    assert!(obs.refreshed && !obs.approval_requested);
    assert_eq!(
        obs.extension,
        ExtensionState::Enabled {
            build: Some("39".into())
        }
    );
    assert_eq!(obs.identity_present, Some(true));
    assert_eq!(obs.cert.as_ref().map(|c| c.state.as_str()), Some("valid"));
    assert_eq!(obs.status_since, Some((3, 1_800_000_000)));
    assert!(matches!(obs.filter, Probe::Ok(ref f) if f.mode.as_deref() == Some("guarding")));
    // Only read-only verbs ran.
    for args in &fake.calls {
        assert!(
            [
                "systemextensionsctl",
                "--list",
                "--status",
                "--ping",
                "--cert-status",
                "--filter-status"
            ]
            .contains(&args[0].as_str()),
            "{args:?}"
        );
        assert_eq!(args.len(), 1, "{args:?}");
    }
}

#[test]
fn without_the_extension_no_provider_query_runs() {
    let mut fake = Fake::new(vec![("list", list(&[]))]);
    fake.extension = ok_run("");
    let mut obs = Observation {
        identity_present: Some(true),
        ..Observation::default()
    };
    refresh(&mut fake, &mut obs, false, 1);
    assert_eq!(obs.extension, ExtensionState::NotFound);
    assert_eq!(obs.identity_present, None);
    assert!(matches!(obs.provider, Probe::Unknown));
    assert_eq!(fake.names(), vec!["systemextensionsctl", "--list"]);
}

#[test]
fn an_unreachable_provider_is_not_asked_again_in_the_same_refresh() {
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 1)])),
        ("status", failed_run(69, "", "xpc_connection_invalid\n")),
        ("filter-status", filter("provider_unavailable", 69, "open")),
    ]);
    fake.extension = ok_run(
        "*\t*\tABCDE12345\tdev.aegis.macos.PacketTunnel (0.1.0/39)\tFrivane\t[activated enabled]\n",
    );
    let mut obs = Observation::default();
    let events = refresh(&mut fake, &mut obs, true, 1);
    assert!(obs.provider.provider_unreachable());
    assert_eq!(events, vec!["status exit=69 code=xpc_connection_invalid"]);
    assert!(!fake
        .names()
        .iter()
        .any(|n| n == "--ping" || n == "--cert-status"));
}

#[test]
fn import_waits_for_a_down_tunnel() {
    let mut obs = Observation {
        profiles: Probe::Ok(vec![profile(true, 3)]),
        ..Observation::default()
    };
    assert!(!import_allowed(&obs));
    obs.profiles = Probe::Ok(vec![profile(true, 1)]);
    assert!(import_allowed(&obs));
}
