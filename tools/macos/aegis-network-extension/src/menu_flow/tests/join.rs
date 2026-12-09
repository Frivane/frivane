use super::*;

#[test]
fn the_join_verb_is_the_cli_enroll_of_the_inbox_copy() {
    let copy = PathBuf::from("/Users/someone/Library/Application Support/dev.aegis.macos/join/join-0123456789abcdef.aegis-invite");
    for replace_identity in [false, true] {
        let verb = HostVerb::Enroll {
            path: copy.clone(),
            replace_identity,
        };
        assert_eq!(
            parse_host_args(&argv(&verb)),
            Ok(HostCommand::Enroll {
                path: copy.clone(),
                // The host removes the menu's own copy after a commit.
                remove_source: true,
                replace_identity,
            })
        );
        assert!(!verb.name().contains('/'), "{}", verb.name());
        // Precheck (3 x 10 s), redeem (60 s), prompt (120 s), import (10 s).
        assert!(verb.bound().as_secs() > 30 + 60 + 120 + 10);
    }
    assert_eq!(
        HostVerb::Enroll {
            path: copy,
            replace_identity: true
        }
        .name(),
        "enroll --replace-identity"
    );
}

#[test]
fn join_reports_every_progress_step_and_succeeds_only_when_joined() {
    let progress = "enroll_progress=checking\nenroll_progress=preparing\nenroll_progress=contacting\nenroll_progress=approving\nadministrator approval required for this identity change; answer the system prompt (at most 120s)\nenroll_progress=importing\n";
    let mut fake = Fake::new(vec![("enroll", enrolled(0, "joined", progress))]);
    let mut steps = Vec::new();
    let outcome = join(
        &mut fake,
        Path::new("/x/join-1.aegis-invite"),
        false,
        &mut |step| steps.push(step),
    );
    assert!(outcome.ok, "{outcome:?}");
    assert!(outcome.message.starts_with("You joined Frivane"));
    assert_eq!(
        steps,
        [
            JoinStep::Checking,
            JoinStep::Preparing,
            JoinStep::Contacting,
            JoinStep::Approving,
            JoinStep::Importing,
        ]
    );
    assert_eq!(outcome.events, ["enroll exit=0 code=none"]);
    assert_eq!(fake.calls[0][0], "--enroll");
    assert!(fake.calls[0].contains(&"--remove-source".to_owned()));

    // An exit 0 without the joined line is never a success.
    let mut fake = Fake::new(vec![("enroll", ok_run("something else\n"))]);
    assert!(
        !join(
            &mut fake,
            Path::new("/x/a.aegis-invite"),
            false,
            &mut |_| {}
        )
        .ok
    );
    // 73: joined, a temporary file left behind.
    let mut fake = Fake::new(vec![(
        "enroll",
        enrolled(73, "joined", "import_source_removal_incomplete\n"),
    )]);
    assert!(
        join(
            &mut fake,
            Path::new("/x/a.aegis-invite"),
            false,
            &mut |_| {}
        )
        .ok
    );
}

#[test]
fn join_failures_say_what_to_do_and_name_their_code() {
    let cases = [
        (
            43,
            "enroll_invitation_rejected",
            "expired or was already used",
        ),
        (
            44,
            "enroll_authority_unreachable",
            "could not reach its server",
        ),
        (42, "enroll_session_live", "Disconnect first"),
        (
            41,
            "enroll_identity_present",
            "already has a working Frivane identity",
        ),
        (40, "invite_not_canonical", "not a valid Frivane invitation"),
        (45, "enroll_certificate_not_yet_valid", "date and time"),
        (45, "enroll_staging_conflict", "could not prepare this Mac"),
        (
            67,
            "identity_authorization_refused",
            "No administrator password",
        ),
        (69, "service_unavailable", "not running"),
        (65, "provider_refused session_live", "Disconnect first"),
    ];
    for (exit, code, text) in cases {
        let line = "enroll_result=failed stage=redeem redeem=rejected import=not_sent staging=kept invite=kept\n";
        let mut fake = Fake::new(vec![(
            "enroll",
            failed_run(exit, line, &format!("{code}\n")),
        )]);
        let outcome = join(
            &mut fake,
            Path::new("/x/a.aegis-invite"),
            false,
            &mut |_| {},
        );
        assert!(!outcome.ok, "{exit}");
        assert!(
            outcome.message.contains(text),
            "{exit}: {}",
            outcome.message
        );
        let last = code.split(' ').next_back().unwrap();
        assert!(
            outcome.message.ends_with(&format!("(code: {last})")),
            "{}",
            outcome.message
        );
    }
    // Killed at the outer bound: the result is unknown.
    let mut fake = Fake::new(vec![(
        "enroll",
        Run {
            exit: None,
            timed_out: true,
            ..Run::default()
        },
    )]);
    let outcome = join(
        &mut fake,
        Path::new("/x/a.aegis-invite"),
        false,
        &mut |_| {},
    );
    assert!(!outcome.ok && outcome.message.contains("could not confirm"));
    // The same in Russian.
    crate::menu_l10n::with(crate::menu_l10n::Lang::Ru, || {
        let mut fake = Fake::new(vec![(
            "enroll",
            failed_run(43, "", "enroll_invitation_rejected\n"),
        )]);
        let outcome = join(
            &mut fake,
            Path::new("/x/a.aegis-invite"),
            false,
            &mut |_| {},
        );
        assert!(
            outcome.message.contains("приглашения истёк"),
            "{}",
            outcome.message
        );
        assert!(outcome
            .message
            .ends_with("(код: enroll_invitation_rejected)"));
    });
}

#[test]
fn a_committed_join_that_could_not_replace_the_profile_says_to_connect() {
    let mut fake = Fake::new(vec![(
        "enroll",
        enrolled(47, "joined", "existing_profile_not_idle\n"),
    )]);
    let outcome = join(
        &mut fake,
        Path::new("/x/a.aegis-invite"),
        false,
        &mut |_| {},
    );
    assert!(outcome.ok, "{outcome:?}");
    assert!(
        outcome.message.contains("Choose Connect"),
        "{}",
        outcome.message
    );
    assert!(outcome.message.contains("existing_profile_not_idle"));
    assert!(!outcome.message.contains("Joining failed"));
    crate::menu_l10n::with(crate::menu_l10n::Lang::Ru, || {
        let mut fake = Fake::new(vec![(
            "enroll",
            enrolled(47, "joined", "existing_profile_not_idle\n"),
        )]);
        let outcome = join(
            &mut fake,
            Path::new("/x/a.aegis-invite"),
            false,
            &mut |_| {},
        );
        assert!(
            outcome.message.contains("Подключить"),
            "{}",
            outcome.message
        );
        assert!(outcome.message.contains("existing_profile_not_idle"));
        assert!(!outcome.message.contains("Присоединиться не удалось"));
    });
}

#[test]
fn a_profile_the_host_will_not_adopt_stays_a_typed_join_refusal() {
    let mut fake = Fake::new(vec![(
        "enroll",
        enrolled(2, "joined", "existing_provider_profile_refused\n"),
    )]);
    let outcome = join(
        &mut fake,
        Path::new("/x/a.aegis-invite"),
        false,
        &mut |_| {},
    );
    assert!(!outcome.ok);
    assert!(
        outcome
            .message
            .contains("existing_provider_profile_refused"),
        "{}",
        outcome.message
    );
    assert!(!outcome.message.starts_with("Joining failed"));
}

#[test]
fn join_waits_for_a_disconnect_like_an_import() {
    let mut obs = Observation {
        profiles: Probe::Ok(vec![profile(true, 3)]),
        ..Observation::default()
    };
    assert!(!join_allowed(&obs));
    obs.profiles = Probe::Ok(vec![profile(true, 1)]);
    assert!(join_allowed(&obs));
}
