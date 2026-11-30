use super::*;

#[test]
fn v13_lan_change_disconnected_saves_without_starting() {
    for lan in [LanAccess::Allow, LanAccess::Block] {
        let mut fake = Fake::new(vec![
            ("list", list(&[profile(true, 1)])),
            ("profile-terms", terms()),
            ("save-profile --replace-existing", saved(NEW_GENERATION)),
        ]);
        assert!(change_lan(&mut fake, GENERATION, lan, false).ok);
        let args = fake.calls.last().unwrap();
        assert_eq!(&args[args.len() - 2..], &["--lan", lan.code()]);
        assert!(fake.script.is_empty());
    }
}

#[test]
fn v13_lan_connected_change_stops_observes_saves_then_starts_exact_generation() {
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 3)])),
        ("profile-terms", terms()),
        ("disconnect", started(GENERATION)),
        ("list", list(&[profile(true, 1)])),
        ("save-profile --replace-existing", saved(NEW_GENERATION)),
        ("filter-status", filter("ok", 0, "open")),
        ("connect", started(NEW_GENERATION)),
    ]);
    assert!(change_lan(&mut fake, GENERATION, LanAccess::Allow, true).ok);
    assert_eq!(fake.calls.last().unwrap()[2], NEW_GENERATION);
    assert!(fake.script.is_empty());
}

#[test]
fn v13_lan_change_refuses_stale_unknown_busy_and_unconfirmed_profiles() {
    for profiles in [
        vec![],
        vec![profile(true, 1), profile(true, 1)],
        vec![profile(false, 1)],
        vec![profile(true, 2)],
        vec![profile(true, 3)],
        vec![profile(true, 5)],
    ] {
        let mut fake = Fake::new(vec![("list", list(&profiles))]);
        assert!(!change_lan(&mut fake, GENERATION, LanAccess::Allow, false).ok);
        assert_eq!(fake.calls.len(), 1);
    }
    let mut fake = Fake::new(vec![("list", list(&[profile(true, 1)]))]);
    assert!(!change_lan(&mut fake, "stale", LanAccess::Block, false).ok);
}

#[test]
fn v13_lan_failed_save_never_reconnects() {
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 3)])),
        ("profile-terms", terms()),
        ("disconnect", started(GENERATION)),
        ("list", list(&[profile(true, 1)])),
        (
            "save-profile --replace-existing",
            failed_run(
                2,
                "owner_generation=new saved=unknown\n",
                "profile_flags_not_persisted\n",
            ),
        ),
    ]);
    assert!(!change_lan(&mut fake, GENERATION, LanAccess::Block, true).ok);
    assert!(fake.script.is_empty());
    assert!(!fake.names().contains(&"--connect".into()));
}

#[test]
fn v13_enrollment_saves_allow_and_does_not_connect() {
    let mut fake = Fake::new(vec![
        ("profile-terms", terms()),
        ("list", list(&[])),
        ("save-profile", saved(NEW_GENERATION)),
    ]);
    assert!(save_enrolled_profile(&mut fake).ok);
    let save = fake.calls.last().unwrap();
    assert_eq!(save.last().map(String::as_str), Some("allow"));
    assert!(!save.iter().any(|arg| arg == "--replace-existing"));
    assert!(fake.script.is_empty());
}

#[test]
fn connect_checks_the_guard_reads_the_terms_and_starts_the_profile() {
    let mut fake = Fake::new(vec![
        ("filter-status", filter("ok", 0, "open")),
        ("profile-terms", terms()),
        ("list", list(&[profile(true, 1)])),
        ("connect", started(GENERATION)),
    ]);
    let outcome = connect(&mut fake);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(
        fake.calls.last().unwrap(),
        &vec![
            "--connect".to_owned(),
            PROVIDER_ID.into(),
            GENERATION.into(),
            RELAY.into()
        ]
    );
    assert_eq!(outcome.events.len(), 4);
}

#[test]
fn connect_turns_the_guard_on_and_saves_a_first_profile() {
    let mut fake = Fake::new(vec![
        ("filter-status", filter("not_configured", 30, "open")),
        ("enable-filter", filter("ok", 0, "open")),
        ("filter-status", filter("ok", 0, "open")),
        ("profile-terms", terms()),
        ("list", list(&[])),
        ("save-profile", saved(NEW_GENERATION)),
        ("connect", started(NEW_GENERATION)),
    ]);
    let outcome = connect(&mut fake);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(fake.calls.last().unwrap()[2], NEW_GENERATION);
}

#[test]
fn connect_never_starts_without_a_running_guard() {
    for script in [
        vec![
            ("filter-status", filter("disabled", 31, "open")),
            (
                "enable-filter",
                failed_run(
                    35,
                    "filter_result=permission_denied exit_code=35 filter_saved=unknown\n",
                    "",
                ),
            ),
        ],
        vec![("filter-status", filter("not_attached", 33, "open"))],
        vec![(
            "filter-status",
            failed_run(
                34,
                "filter_result=failed exit_code=34 configured=unknown\n",
                "filter_internal_error\n",
            ),
        )],
    ] {
        let mut fake = Fake::new(script);
        let outcome = connect(&mut fake);
        assert!(!outcome.ok);
        assert!(
            !fake
                .names()
                .iter()
                .any(|n| n == "--connect" || n == "--profile-terms"),
            "{:?}",
            fake.names()
        );
    }
}

#[test]
fn connect_rewrites_a_stale_profile_once() {
    let mut fake = Fake::new(vec![
        ("filter-status", filter("ok", 0, "open")),
        ("profile-terms", terms()),
        ("list", list(&[profile(true, 1)])),
        (
            "connect",
            failed_run(
                2,
                "",
                &format!("owner_generation={GENERATION} saved_profile_typed_intent_mismatch\n"),
            ),
        ),
        ("save-profile --replace-existing", saved(NEW_GENERATION)),
        ("connect", started(NEW_GENERATION)),
    ]);
    let outcome = connect(&mut fake);
    assert!(outcome.ok, "{outcome:?}");
    assert!(fake.calls.contains(&vec![
        "--save-profile".into(),
        PROVIDER_ID.into(),
        RELAY.into(),
        "--replace-existing".into(),
        "--lan".into(),
        "block".into()
    ]));
}

#[test]
fn connect_rewrites_an_invalid_idle_profile_before_starting() {
    let mut fake = Fake::new(vec![
        ("filter-status", filter("ok", 0, "open")),
        ("profile-terms", terms()),
        ("list", list(&[profile(false, 1)])),
        ("save-profile --replace-existing", saved(NEW_GENERATION)),
        ("connect", started(NEW_GENERATION)),
    ]);
    assert!(connect(&mut fake).ok);
}

#[test]
fn connect_without_terms_asks_for_the_invitation() {
    let mut fake = Fake::new(vec![
        ("filter-status", filter("ok", 0, "open")),
        (
            "profile-terms",
            failed_run(65, "", "provider_refused provider_identity_missing\n"),
        ),
    ]);
    let outcome = connect(&mut fake);
    assert!(!outcome.ok);
    assert!(
        // v45: the invitation is now a file the user joins with.
        outcome
            .message
            .contains("joined with your invitation yet, do that first"),
        "{}",
        outcome.message
    );
    assert!(outcome
        .message
        .ends_with("(code: provider_identity_missing)"));
}

#[test]
fn connect_refuses_several_profiles() {
    let mut second = profile(true, 1);
    second.index = 1;
    let mut fake = Fake::new(vec![
        ("filter-status", filter("ok", 0, "open")),
        ("profile-terms", terms()),
        ("list", list(&[profile(true, 1), second])),
    ]);
    let outcome = connect(&mut fake);
    assert!(!outcome.ok);
    assert!(outcome.message.contains("More than one"));
}

#[test]
fn disconnect_names_the_exact_profile() {
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 3)])),
        ("profile-terms", terms()),
        ("disconnect", started(GENERATION)),
    ]);
    let outcome = disconnect(&mut fake);
    assert!(outcome.ok);
    assert_eq!(
        fake.calls.last().unwrap(),
        &vec![
            "--disconnect".to_owned(),
            PROVIDER_ID.into(),
            GENERATION.into(),
            RELAY.into()
        ]
    );
}

#[test]
fn disconnect_falls_back_to_the_emergency_stop() {
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 4)])),
        ("profile-terms", failed_run(69, "", "xpc_connection_invalid\n")),
        (
            "emergency-stop",
            ok_run("stop_requested index=0 owner_generation=x native_vpn_status_before=4 on_demand_enabled=false\nemergency_stop_requested=1 disconnected=unknown\n"),
        ),
    ]);
    let outcome = disconnect(&mut fake);
    assert!(outcome.ok);
    assert_eq!(outcome.events.len(), 3);
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 3)])),
        ("profile-terms", terms()),
        (
            "disconnect",
            failed_run(
                2,
                "",
                "owner_generation=x saved_profile_typed_intent_mismatch\n",
            ),
        ),
        (
            "emergency-stop",
            ok_run("emergency_stop_requested=1 disconnected=unknown\n"),
        ),
    ]);
    assert!(disconnect(&mut fake).ok);
}

/// Build 63: an updated Mac still has one idle profile of this provider
/// whose saved shape no longer parses (`intent_valid=false`). Connect
/// rewrites it with `--replace-existing` and that profile's own LAN.
/// Enrollment has to do the same, not force Allow and not connect.
#[test]
fn enrollment_replaces_an_old_idle_profile_the_way_connect_does() {
    for lan in [LanAccess::Allow, LanAccess::Block] {
        let mut old = profile(false, 1);
        old.lan_access = lan;
        let mut fake = Fake::new(vec![
            ("profile-terms", terms()),
            ("list", list(&[old])),
            ("save-profile --replace-existing", saved(NEW_GENERATION)),
        ]);
        let outcome = save_enrolled_profile(&mut fake);
        assert!(outcome.ok, "{lan:?} {outcome:?}");
        let save = fake
            .calls
            .iter()
            .find(|args| args.first().is_some_and(|arg| arg == "--save-profile"))
            .expect("replace");
        assert!(save.iter().any(|arg| arg == "--replace-existing"));
        assert_eq!(
            save.last().map(String::as_str),
            Some(lan.code()),
            "{save:?}"
        );
        assert!(!fake.names().iter().any(|name| name == "--connect"));
        assert!(fake.script.is_empty());
    }
}

/// `--list` prints only this provider. Another VPN is not in that list, so
/// enrollment creates this provider's profile and does not replace anything.
#[test]
fn enrollment_creates_our_profile_when_the_list_has_none_of_ours() {
    let mut fake = Fake::new(vec![
        ("profile-terms", terms()),
        ("list", list(&[])),
        ("save-profile", saved(NEW_GENERATION)),
    ]);
    let outcome = save_enrolled_profile(&mut fake);
    assert!(outcome.ok, "{outcome:?}");
    let save = fake
        .calls
        .iter()
        .find(|args| args.first().is_some_and(|arg| arg == "--save-profile"))
        .expect("create");
    assert!(!save.iter().any(|arg| arg == "--replace-existing"));
    assert_eq!(save.get(1).map(String::as_str), Some(PROVIDER_ID));
    assert_eq!(save.last().map(String::as_str), Some("allow"));
    assert!(!fake.names().iter().any(|name| name == "--connect"));
    assert!(fake.script.is_empty());
}

/// A profile that already matches is the one Connect would start. Enrollment
/// does not rewrite it and does not connect.
#[test]
fn enrollment_keeps_a_valid_idle_profile() {
    let mut fake = Fake::new(vec![
        ("profile-terms", terms()),
        ("list", list(&[profile(true, 1)])),
    ]);
    let outcome = save_enrolled_profile(&mut fake);
    assert!(outcome.ok, "{outcome:?}");
    assert!(fake
        .names()
        .iter()
        .all(|name| name != "--save-profile" && name != "--connect"));
    assert!(fake.script.is_empty());
}

/// Not idle, or more than one profile of this provider: the same typed
/// refusal Connect uses, and no save.
#[test]
fn enrollment_refuses_a_busy_or_duplicate_profile_without_saving() {
    let mut busy = Fake::new(vec![
        ("profile-terms", terms()),
        ("list", list(&[profile(false, 3)])),
    ]);
    let outcome = save_enrolled_profile(&mut busy);
    assert!(!outcome.ok);
    assert!(
        outcome.message.contains("existing_profile_not_idle"),
        "{}",
        outcome.message
    );
    assert!(!busy.names().iter().any(|name| name == "--save-profile"));

    let mut second = profile(false, 1);
    second.index = 1;
    let mut many = Fake::new(vec![
        ("profile-terms", terms()),
        ("list", list(&[profile(false, 1), second])),
    ]);
    let outcome = save_enrolled_profile(&mut many);
    assert!(!outcome.ok);
    assert!(
        outcome
            .message
            .contains("multiple_provider_profiles_refused"),
        "{}",
        outcome.message
    );
    assert!(!many.names().iter().any(|name| name == "--save-profile"));
}

/// The host refused to adopt the profile (`save_target`: not this provider's
/// idle profile, or the exact-ownership check). The typed code stays, and
/// enrollment does not connect.
#[test]
fn enrollment_keeps_a_typed_refusal_when_the_host_will_not_adopt_the_profile() {
    for code in [
        "existing_provider_profile_refused",
        "exact_owned_profile_required",
    ] {
        let mut fake = Fake::new(vec![
            ("profile-terms", terms()),
            ("list", list(&[profile(false, 1)])),
            (
                "save-profile --replace-existing",
                failed_run(
                    2,
                    "owner_generation=new saved=false\n",
                    &format!("owner_generation=new {code}\n"),
                ),
            ),
        ]);
        let outcome = save_enrolled_profile(&mut fake);
        assert!(!outcome.ok, "{code}");
        assert!(
            outcome.message.contains(code),
            "{code}: {}",
            outcome.message
        );
        assert!(!fake.names().iter().any(|name| name == "--connect"));
        assert!(fake.script.is_empty());
    }
}

#[test]
fn a_committed_profile_failure_defers_unless_adoption_was_refused() {
    use crate::host_lifecycle::EXIT_ENROLL_PROFILE_DEFERRED;
    assert_eq!(
        committed_enroll_profile_exit(Some("existing_provider_profile_refused")),
        2
    );
    assert_eq!(
        committed_enroll_profile_exit(Some("exact_owned_profile_required")),
        2
    );
    assert_eq!(
        committed_enroll_profile_exit(Some("existing_profile_not_idle")),
        EXIT_ENROLL_PROFILE_DEFERRED
    );
    assert_eq!(
        committed_enroll_profile_exit(Some("multiple_provider_profiles_refused")),
        EXIT_ENROLL_PROFILE_DEFERRED
    );
    assert_eq!(
        committed_enroll_profile_exit(None),
        EXIT_ENROLL_PROFILE_DEFERRED
    );
    let english =
        String::from("Disconnect first, then try again. (code: existing_profile_not_idle)");
    let parsed = refusal_code(&english);
    assert_eq!(parsed.as_deref(), Some("existing_profile_not_idle"));
    let russian =
        String::from("Сначала отключитесь, затем повторите. (код: existing_profile_not_idle)");
    let parsed_ru = refusal_code(&russian);
    assert_eq!(parsed_ru.as_deref(), Some("existing_profile_not_idle"));
    assert_eq!(refusal_code("no code here"), None);
}
