use super::*;

#[test]
fn every_menu_verb_is_an_existing_cli_command() {
    let dir = PathBuf::from("/Users/someone/aegis-enroll");
    let cases = [
        (HostVerb::List, HostCommand::List),
        (HostVerb::ProviderStatus, HostCommand::Xpc(Verb::Status)),
        (HostVerb::Ping, HostCommand::Xpc(Verb::Ping)),
        (HostVerb::CertStatus, HostCommand::Xpc(Verb::CertStatus)),
        (HostVerb::ProfileTerms, HostCommand::Xpc(Verb::ProfileTerms)),
        (HostVerb::FilterStatus, HostCommand::FilterStatus),
        (HostVerb::EnableFilter, HostCommand::EnableFilter),
        (HostVerb::RequestActivation, HostCommand::RequestActivation),
        (
            HostVerb::Import {
                dir: dir.clone(),
                remove_source: false,
            },
            HostCommand::Import {
                dir: dir.clone(),
                remove_source: false,
            },
        ),
        (
            HostVerb::Import {
                dir: dir.clone(),
                remove_source: true,
            },
            HostCommand::Import {
                dir,
                remove_source: true,
            },
        ),
        (
            HostVerb::SaveProfile {
                lan_access: crate::configuration::LanAccess::Allow,
                relay: relay(),
                replace_existing: false,
            },
            HostCommand::SaveProfile {
                lan_access: crate::configuration::LanAccess::Allow,
                relay: relay(),
                replace_existing: false,
            },
        ),
        (
            HostVerb::SaveProfile {
                lan_access: crate::configuration::LanAccess::Allow,
                relay: relay(),
                replace_existing: true,
            },
            HostCommand::SaveProfile {
                lan_access: crate::configuration::LanAccess::Allow,
                relay: relay(),
                replace_existing: true,
            },
        ),
        (
            HostVerb::RewriteStaleProfile {
                lan_access: crate::configuration::LanAccess::Block,
                relay: relay(),
            },
            HostCommand::RewriteStaleProfile {
                lan_access: crate::configuration::LanAccess::Block,
                relay: relay(),
            },
        ),
        (
            HostVerb::Connect {
                owner_generation: GENERATION.into(),
                relay: relay(),
            },
            HostCommand::Owned {
                verb: OwnedVerb::Connect,
                owner_generation: GENERATION.into(),
                relay: relay(),
                // Never the QA window flag: the product default.
                window: WindowMode::default(),
            },
        ),
        (
            HostVerb::Disconnect {
                owner_generation: GENERATION.into(),
                relay: relay(),
            },
            HostCommand::Owned {
                verb: OwnedVerb::Disconnect,
                owner_generation: GENERATION.into(),
                relay: relay(),
                window: WindowMode::default(),
            },
        ),
        (HostVerb::EmergencyStop, HostCommand::EmergencyStop),
    ];
    for (verb, expected) in cases {
        let parsed = parse_host_args(&argv(&verb));
        assert_eq!(parsed, Ok(expected.clone()), "{}", verb.name());
        // None weakens the leak guard or removes an identity or a profile.
        assert!(!matches!(
            expected,
            HostCommand::DisableFilter
                | HostCommand::RemoveFilter
                | HostCommand::RemoveProfile
                | HostCommand::Deactivate
                | HostCommand::Xpc(Verb::ForgetIdentity | Verb::Renew)
        ));
    }
}

#[test]
fn outer_bounds_exceed_the_hosts_own_bounds() {
    let secs = |verb: HostVerb| verb.bound().as_secs();
    // XPC verbs: 10 s; profile and filter-status verbs: 30 s.
    assert!(secs(HostVerb::ProviderStatus) > 10);
    assert!(secs(HostVerb::List) > 30);
    assert!(secs(HostVerb::FilterStatus) > 30);
    assert!(secs(HostVerb::EmergencyStop) > 30);
    // Activation: 120 s callback + 30 s service; filter enable: 120 s.
    assert!(
        secs(HostVerb::RequestActivation)
            > crate::host_lifecycle::ACTIVATION_TIMEOUT_SECS
                + crate::host_lifecycle::PROVIDER_SERVICE_TIMEOUT_SECS
    );
    assert!(secs(HostVerb::EnableFilter) > 120);
    assert!(
        secs(HostVerb::Import {
            dir: PathBuf::from("/x"),
            remove_source: false
        }) > 130
    );
}

#[test]
fn verb_names_never_carry_an_operand() {
    let verb = HostVerb::Import {
        dir: PathBuf::from("/Users/someone/secret-folder"),
        remove_source: true,
    };
    assert_eq!(verb.name(), "import --remove-source");
    let verb = HostVerb::Connect {
        owner_generation: GENERATION.into(),
        relay: relay(),
    };
    assert_eq!(verb.name(), "connect");
}

#[test]
fn a_bounded_child_reports_exit_stdout_and_streamed_stderr() {
    let mut seen = Vec::new();
    let run = run_bounded(
        Path::new("/bin/sh"),
        &[
            "-c".into(),
            "echo out; echo first >&2; echo second >&2; exit 3".into(),
        ],
        Duration::from_secs(10),
        &mut |line| seen.push(line.to_owned()),
    );
    assert_eq!(run.exit, Some(3));
    assert_eq!(run.stdout, "out\n");
    assert_eq!(run.stderr, "first\nsecond\n");
    assert_eq!(seen, vec!["first", "second"]);
    assert!(!run.timed_out);
    assert_eq!(run.code(), Some("second".into()));
}

#[test]
fn a_child_past_its_outer_bound_is_killed() {
    let started = Instant::now();
    let run = run_bounded(
        Path::new("/bin/sleep"),
        &["5".into()],
        Duration::from_millis(300),
        &mut |_| {},
    );
    assert!(run.timed_out);
    assert_eq!(run.exit, None);
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(run.summary("x").ends_with("outer_bound_expired"));
}

#[test]
fn a_child_that_cannot_start_is_a_failed_run() {
    let run = run_bounded(
        Path::new("/nonexistent/aegis-ne-host"),
        &[],
        Duration::from_secs(1),
        &mut |_| {},
    );
    assert_eq!(run.exit, None);
    assert!(!run.ok());
}
