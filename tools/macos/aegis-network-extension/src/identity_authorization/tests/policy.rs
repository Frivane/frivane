use super::*;

#[test]
fn identity_authorization_rule_admits_only_a_non_shared_admin_authentication() {
    let registered = registered_definition(IDENTITY_RIGHT);
    assert!(right_admissible(&registered));
    // Stricter is still admissible.
    for timeout in [0, 1] {
        assert!(right_admissible(&RightDefinition {
            timeout: Some(timeout),
            ..registered.clone()
        }));
    }
    assert!(right_admissible(&RightDefinition {
        authenticate_user: None,
        allow_root: None,
        session_owner: None,
        ..registered.clone()
    }));
    type Weaken = fn(&mut RightDefinition);
    let weakened: [(&str, Weaken); 16] = [
        ("class allow", |d| d.class = Some("allow".into())),
        ("class rule", |d| d.class = Some("rule".into())),
        ("class absent", |d| d.class = None),
        ("group staff", |d| d.group = Some("staff".into())),
        ("group absent", |d| d.group = None),
        ("shared", |d| d.shared = Some(true)),
        ("shared absent", |d| d.shared = None),
        ("timeout long", |d| d.timeout = Some(RIGHT_TIMEOUT_SECS + 1)),
        ("timeout negative", |d| d.timeout = Some(-1)),
        ("timeout absent", |d| d.timeout = None),
        ("no authentication", |d| d.authenticate_user = Some(false)),
        ("root", |d| d.allow_root = Some(true)),
        ("session owner", |d| d.session_owner = Some(true)),
        ("delegated", |d| d.escalating = true),
        ("malformed", |d| d.malformed = true),
        ("empty", |d| *d = RightDefinition::default()),
    ];
    for (name, weaken) in weakened {
        let mut definition = registered.clone();
        weaken(&mut definition);
        assert!(!right_admissible(&definition), "{name}");
    }
}

#[test]
fn identity_authorization_registered_cf_definitions_parse_back_admissible() {
    for right in [IDENTITY_RIGHT, FILTER_RIGHT] {
        let parsed = native_test::registered_round_trip(right);
        assert_eq!(parsed, registered_definition(right), "{right:?}");
        assert_eq!(parsed.password_only, Some(true));
        assert_eq!(host_right_admitted(right, Some(&parsed)), Ok(()));
    }
}

/// v30 audit merge: absent or weaker than the rule the host registers
/// refuses, with the right's own codes; the registered rule passes. The
/// leak-guard prompt names the leak guard, never the identity.
#[test]
fn identity_authorization_host_admits_only_the_registered_strict_rule() {
    for (right, unregistered, inadmissible) in [
        (
            FILTER_RIGHT,
            "filter_authorization_right_unregistered",
            "filter_authorization_right_inadmissible",
        ),
        (
            IDENTITY_RIGHT,
            "identity_authorization_right_unregistered",
            "identity_authorization_right_inadmissible",
        ),
    ] {
        assert_eq!(host_right_admitted(right, None), Err(unregistered));
        let registered = registered_definition(right);
        for weaken in [
            (|d: &mut RightDefinition| d.shared = Some(true)) as fn(&mut RightDefinition),
            |d| d.allow_root = Some(true),
            |d| d.session_owner = Some(true),
            |d| d.group = Some("staff".into()),
            |d| d.escalating = true,
            |d| d.timeout = Some(RIGHT_TIMEOUT_SECS + 1),
            |d| d.password_only = None,
        ] {
            let mut definition = registered.clone();
            weaken(&mut definition);
            assert_eq!(
                host_right_admitted(right, Some(&definition)),
                Err(inadmissible),
                "{definition:?}"
            );
        }
    }
    let (filter_prompt, filter_comment) = right_text(FILTER_RIGHT);
    let (identity_prompt, identity_comment) = right_text(IDENTITY_RIGHT);
    assert_eq!(identity_prompt, c"change the AEGIS VPN device identity");
    assert!(filter_prompt.to_str().unwrap().contains("leak guard"));
    assert!(!filter_prompt.to_str().unwrap().contains("identity"));
    assert!(filter_comment.to_str().unwrap().contains("leak guard"));
    assert_ne!(filter_comment, identity_comment);
}

#[test]
fn identity_authorization_parser_reads_rule_lists_prompts_and_types() {
    use Value::*;
    let proof = native_test::parse_entries(&[
        ("class", Text("rule")),
        ("k-of-n", Number(1)),
        ("rule", List(&PROOF_DELEGATES)),
        ("version", Number(2)),
        (
            "comment",
            Text("For making change to network configuration."),
        ),
    ]);
    assert_eq!(proof.class.as_deref(), Some("rule"));
    assert_eq!(proof.k_of_n, Some(1));
    assert_eq!(
        proof.rules,
        Some(PROOF_DELEGATES.map(String::from).to_vec())
    );
    assert!(proof.escalating && !proof.malformed && !proof.entitlement_keys);
    // One name instead of a list is still a delegate.
    let single = native_test::parse_entries(&[("rule", Text("authenticate-admin-nonshared"))]);
    assert_eq!(
        single.rules,
        Some(vec!["authenticate-admin-nonshared".into()])
    );
    let entitled = native_test::parse_entries(&[
        ("class", Text("evaluate-mechanisms")),
        ("mechanisms", List(&[ENTITLED_MECHANISM])),
        ("shared", Flag(true)),
        ("tries", Number(1)),
    ]);
    assert_eq!(entitled.mechanisms, Some(vec![ENTITLED_MECHANISM.into()]));
    let prompt = native_test::parse_entries(&[
        ("class", Text("user")),
        ("password-only", Flag(true)),
        (
            "default-prompt",
            Prompts(&[("", "change the AEGIS VPN device identity")]),
        ),
    ]);
    assert_eq!(prompt.password_only, Some(true));
    assert_eq!(
        prompt.default_prompt.as_deref(),
        Some("change the AEGIS VPN device identity")
    );
    assert!(!prompt.prompt_differs && !prompt.malformed);
    let localized = native_test::parse_entries(&[(
        "default-prompt",
        Prompts(&[
            ("", "change the AEGIS VPN device identity"),
            ("fr", "autre"),
        ]),
    )]);
    assert!(localized.prompt_differs);
    let only_localized = native_test::parse_entries(&[("default-prompt", Prompts(&[("de", "x")]))]);
    assert!(!only_localized.prompt_differs);
    assert_eq!(only_localized.default_prompt, None);
    // Wrong types are malformed, never read as absent.
    for (key, value) in [
        ("k-of-n", Text("1")),
        ("rule", Number(3)),
        ("mechanisms", Text(ENTITLED_MECHANISM)),
        ("password-only", Text("true")),
        (
            "default-prompt",
            Text("change the AEGIS VPN device identity"),
        ),
        ("timeout", Flag(false)),
    ] {
        let parsed = native_test::parse_entries(&[(key, value)]);
        assert!(parsed.malformed, "{key}");
    }
    for key in ["entitled", "entitled-group", "vpn-entitled-group"] {
        let parsed = native_test::parse_entries(&[(key, Flag(true))]);
        assert!(parsed.entitlement_keys && parsed.escalating, "{key}");
    }
}

/// Equal `""`/`en`/`ru` copies are admissible; a one-byte difference, no
/// `""` entry, or a non-string copy is not. Host and provider share
/// `host_right_admitted`.
#[test]
fn identity_authorization_equal_prompt_copies_stay_admissible() {
    use Value::*;
    for right in [IDENTITY_RIGHT, FILTER_RIGHT, GATEWAY_RIGHT] {
        let text = right_text(right).0.to_str().unwrap();
        let mut off = text.as_bytes().to_vec();
        let last = off.len() - 1;
        off[last] ^= 1;
        let off = String::from_utf8(off).unwrap();
        let parsed = |prompts: &[(&str, &str)]| {
            let got = native_test::parse_entries(&[("default-prompt", Prompts(prompts))]);
            RightDefinition {
                default_prompt: got.default_prompt,
                prompt_differs: got.prompt_differs,
                malformed: got.malformed,
                ..registered_definition(right)
            }
        };
        let equal = parsed(&[("", text), ("en", text), ("ru", text)]);
        assert!(
            aegis_right_admissible(right, &equal) && !equal.prompt_differs,
            "{right:?}"
        );
        assert_eq!(host_right_admitted(right, Some(&equal)), Ok(()));
        let differs = parsed(&[("", text), ("en", text), ("ru", off.as_str())]);
        assert!(differs.prompt_differs && !differs.malformed, "{right:?}");
        assert!(!aegis_right_admissible(right, &differs), "{right:?}");
        let bare = parsed(&[("en", text), ("ru", text)]);
        assert!(
            !aegis_right_admissible(right, &bare) && bare.default_prompt.is_none(),
            "{right:?}"
        );
    }
    let bad = native_test::parse_entries(&[(
        "default-prompt",
        PromptNumber {
            text: "change the AEGIS VPN device identity",
            lang: "en",
        },
    )]);
    assert!(bad.malformed && bad.default_prompt.is_some(), "{bad:?}");
}

/// U+0000 inside a judged string is malformed, not a shorter C string.
/// The language copy is substitution 9 of the t200 review: `en` is the
/// `""` text, then U+0000, then `APPROVE A ROUTINE UPDATE`.
#[test]
fn identity_authorization_nul_in_a_rule_string_is_malformed() {
    let tail = "APPROVE A ROUTINE UPDATE";
    let poison = |prefix: &str| {
        let mut units = native_test::utf16(prefix);
        units.push(0);
        units.extend(native_test::utf16(tail));
        units
    };
    for right in [IDENTITY_RIGHT, FILTER_RIGHT, GATEWAY_RIGHT] {
        let text = right_text(right).0.to_str().unwrap();
        let foreign = poison(text);
        let equal_units = native_test::utf16(text);
        let with = |prompts: &[(&str, &[u16])]| {
            let got = native_test::parse_prompt_units(prompts);
            RightDefinition {
                default_prompt: got.default_prompt,
                prompt_differs: got.prompt_differs,
                malformed: got.malformed,
                ..registered_definition(right)
            }
        };
        let copy = with(&[
            ("", equal_units.as_slice()),
            ("en", foreign.as_slice()),
            ("ru", equal_units.as_slice()),
        ]);
        assert!(copy.malformed && !copy.prompt_differs, "{right:?} {copy:?}");
        assert_eq!(copy.default_prompt.as_deref(), Some(text), "{right:?}");
        assert!(!format!("{copy:?}").contains(tail), "{copy:?}");
        assert!(!aegis_right_admissible(right, &copy), "{right:?}");
        assert!(
            host_right_admitted(right, Some(&copy)).is_err(),
            "{right:?}"
        );
        let empty = with(&[
            ("", foreign.as_slice()),
            ("en", equal_units.as_slice()),
            ("ru", equal_units.as_slice()),
        ]);
        assert!(empty.malformed, "{right:?} {empty:?}");
        assert!(empty.default_prompt.is_none(), "{right:?} {empty:?}");
        assert!(!format!("{empty:?}").contains(tail), "{empty:?}");
        assert!(!aegis_right_admissible(right, &empty), "{right:?}");
        let equal = with(&[
            ("", equal_units.as_slice()),
            ("en", equal_units.as_slice()),
            ("ru", equal_units.as_slice()),
        ]);
        assert!(
            aegis_right_admissible(right, &equal) && !equal.prompt_differs && !equal.malformed,
            "{right:?}"
        );
        assert_eq!(host_right_admitted(right, Some(&equal)), Ok(()));
    }
    let clean = native_test::parse_unit_string("class", &native_test::utf16("user"));
    assert_eq!(clean.class.as_deref(), Some("user"));
    assert!(!clean.malformed);
    let class = native_test::parse_unit_string("class", &poison("user"));
    assert!(class.malformed, "{class:?}");
    assert_ne!(class.class.as_deref(), Some("user"));
    let group = native_test::parse_unit_string("group", &poison("admin"));
    assert!(group.malformed, "{group:?}");
    assert_ne!(group.group.as_deref(), Some("admin"));
    let rule = native_test::parse_unit_string("rule", &poison("is-root"));
    assert!(rule.malformed, "{rule:?}");
    let truncated_rule = vec!["is-root".to_string()];
    assert_ne!(rule.rules.as_deref(), Some(truncated_rule.as_slice()));
    let listed = poison("is-root");
    let rules = native_test::parse_unit_list("rule", &[listed.as_slice()]);
    assert!(rules.malformed, "{rules:?}");
    assert_ne!(rules.rules.as_deref(), Some(truncated_rule.as_slice()));
    let mechanism = poison(ENTITLED_MECHANISM);
    let mechanisms = native_test::parse_unit_list("mechanisms", &[mechanism.as_slice()]);
    assert!(mechanisms.malformed, "{mechanisms:?}");
    let truncated_mechanism = vec![ENTITLED_MECHANISM.to_string()];
    assert_ne!(
        mechanisms.mechanisms.as_deref(),
        Some(truncated_mechanism.as_slice())
    );
}

#[test]
fn identity_authorization_proof_rule_admits_only_apples_shape() {
    let apple = apple_rules();
    assert_eq!(proof_rule_admitted(reader(&apple)), Ok(()));
    assert_eq!(proof_rule_state(reader(&apple)), "admitted");
    // Fewer known delegates (an older macOS) still pass while the admin one is kept.
    let mut fewer = apple.clone();
    fewer.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().rules =
        Some(vec!["is-root".into(), PROOF_ADMIN_DELEGATE.into()]);
    assert_eq!(proof_rule_admitted(reader(&fewer)), Ok(()));
    let proof = PROOF_RIGHT.to_str().unwrap();
    type Edit = fn(&mut HashMap<String, RightDefinition>);
    let edits: [(&str, Edit); 22] = [
        ("absent", |r| {
            r.remove(PROOF_RIGHT.to_str().unwrap());
        }),
        ("k-of-n 0", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().k_of_n = Some(0)
        }),
        ("k-of-n 2", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().k_of_n = Some(2)
        }),
        ("k-of-n missing", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().k_of_n = None
        }),
        ("class user", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().class = Some("user".into())
        }),
        ("no delegates", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().rules = None
        }),
        ("unknown delegate", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap())
                .unwrap()
                .rules
                .as_mut()
                .unwrap()
                .push("allow".into())
        }),
        ("admin delegate missing", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().rules =
                Some(vec!["is-root".into(), "entitled".into()])
        }),
        ("top-level mechanisms", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().mechanisms =
                Some(vec!["builtin:authenticate".into()])
        }),
        ("top-level entitled", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap())
                .unwrap()
                .entitlement_keys = true
        }),
        ("malformed", |r| {
            r.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().malformed = true
        }),
        ("admin shared", |r| {
            r.get_mut(PROOF_ADMIN_DELEGATE).unwrap().shared = Some(true)
        }),
        ("admin timeout 300", |r| {
            r.get_mut(PROOF_ADMIN_DELEGATE).unwrap().timeout = Some(300)
        }),
        ("admin allow-root", |r| {
            r.get_mut(PROOF_ADMIN_DELEGATE).unwrap().allow_root = Some(true)
        }),
        ("admin session owner", |r| {
            r.get_mut(PROOF_ADMIN_DELEGATE).unwrap().session_owner = Some(true)
        }),
        ("admin delegate undefined", |r| {
            r.remove(PROOF_ADMIN_DELEGATE);
        }),
        ("is-root with a group", |r| {
            r.get_mut("is-root").unwrap().group = Some("staff".into())
        }),
        ("is-root authenticates", |r| {
            r.get_mut("is-root").unwrap().authenticate_user = Some(true)
        }),
        ("is-root session owner", |r| {
            r.get_mut("is-root").unwrap().session_owner = Some(true)
        }),
        ("_mbsetupuser group admin", |r| {
            r.get_mut("_mbsetupuser-nonshared").unwrap().group = Some("admin".into())
        }),
        ("entitled other mechanism", |r| {
            r.get_mut("entitled").unwrap().mechanisms = Some(vec!["builtin:authenticate".into()])
        }),
        ("entitled delegates", |r| {
            r.get_mut("entitled").unwrap().rules = Some(vec!["allow".into()])
        }),
    ];
    for (name, edit) in edits {
        let mut rules = apple.clone();
        edit(&mut rules);
        assert_eq!(
            proof_rule_admitted(reader(&rules)),
            Err("identity_authorization_proof_rule_unexpected"),
            "{name}"
        );
        assert_eq!(proof_rule_state(reader(&rules)), "unexpected", "{name}");
    }
    assert!(apple.contains_key(proof));
    // A reader that fails is unavailable, never admitted.
    let failing = |_: &CStr| Err("identity_authorization_unavailable");
    assert_eq!(
        proof_rule_admitted(failing),
        Err("identity_authorization_unavailable")
    );
    assert_eq!(proof_rule_state(failing), "unavailable");
}

#[test]
fn identity_authorization_identity_rule_state_reports_each_case() {
    let mut rules = HashMap::new();
    assert_eq!(identity_rule_state(reader(&rules)), "unregistered");
    rules.insert(
        IDENTITY_RIGHT.to_str().unwrap().to_owned(),
        registered_definition(IDENTITY_RIGHT),
    );
    assert_eq!(identity_rule_state(reader(&rules)), "admitted");
    rules.insert(
        IDENTITY_RIGHT.to_str().unwrap().to_owned(),
        RightDefinition {
            password_only: None,
            ..registered_definition(IDENTITY_RIGHT)
        },
    );
    assert_eq!(identity_rule_state(reader(&rules)), "inadmissible");
    assert_eq!(
        identity_rule_state(|_: &CStr| Err("identity_authorization_unavailable")),
        "unavailable"
    );
}

/// The proof statuses the provider tells apart; everything else is invalid.
#[test]
fn identity_authorization_proof_status_and_probe_names_each_outcome() {
    assert_eq!(proof_status(0), Ok(()));
    assert_eq!(proof_status(-60007), Err("identity_authorization_expired"));
    assert_eq!(proof_status(-60005), Err("identity_authorization_denied"));
    for status in [-60006, -60008, -60001, -60033, 1] {
        assert_eq!(proof_status(status), Err("identity_authorization_invalid"));
    }
    assert_eq!(ProofProbe::of_status(0), ProofProbe::Allowed);
    assert_eq!(ProofProbe::of_status(-60005), ProofProbe::Denied);
    assert_eq!(ProofProbe::of_status(-60007), ProofProbe::Failed(-60007));
    for (probe, token, status) in [
        (ProofProbe::Allowed, "allowed", Some(0)),
        (ProofProbe::Denied, "denied", Some(-60005)),
        (ProofProbe::Failed(-60008), "failed", Some(-60008)),
        (ProofProbe::Unavailable, "unavailable", None),
    ] {
        assert_eq!((probe.token(), probe.status()), (token, status));
    }
}

/// v30 review: a failed or unavailable probe (an authd error while the
/// provider starts) was kept for the whole provider process and closed the
/// identity gate until a restart. Only allowed and denied are kept.
#[test]
fn identity_authorization_probe_keeps_only_an_answer_and_retries_a_failure() {
    for answer in [ProofProbe::Allowed, ProofProbe::Denied] {
        let cache = ProbeCache::new();
        let calls = Cell::new(0);
        let script = [
            ProofProbe::Failed(-60008),
            ProofProbe::Unavailable,
            ProofProbe::Failed(-60001),
            answer,
        ];
        let probe = || {
            let next = script[calls.get()];
            calls.set(calls.get() + 1);
            next
        };
        for expected in script {
            assert_eq!(cache.get_or_probe(probe), expected);
        }
        assert_eq!(calls.get(), 4);
        // Kept from then on: no further probe runs.
        for _ in 0..3 {
            assert_eq!(cache.get_or_probe(|| unreachable!("answer kept")), answer);
        }
        assert_eq!(calls.get(), 4);
    }
    for (probe, answer) in [
        (ProofProbe::Allowed, true),
        (ProofProbe::Denied, true),
        (ProofProbe::Failed(-60006), false),
        (ProofProbe::Unavailable, false),
    ] {
        assert_eq!(probe.is_answer(), answer, "{probe:?}");
    }
    // The provider's probe goes through the cache, never a once-only cell.
    let source = concat!(
        include_str!("../../identity_authorization.rs"),
        include_str!("../native.rs"),
        include_str!("../host.rs")
    );
    let body = source
        .split("pub(crate) fn proof_probe() -> ProofProbe {")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("proof_probe body");
    assert!(body.contains("static PROBE: ProbeCache"), "{body}");
    assert!(
        !source.contains("OnceLock"),
        "a once-only cell keeps a failure"
    );
}

/// v30: the provider's verifier reads the identity rule, then the proof
/// rule, then copies the form for `PROOF_RIGHT` alone; each failure
/// refuses, and through the gate the form stays spent.
#[test]
fn identity_authorization_provider_verifier_checks_rules_before_the_form() {
    let mut rules = apple_rules();
    rules.insert(
        IDENTITY_RIGHT.to_str().unwrap().to_owned(),
        registered_definition(IDENTITY_RIGHT),
    );
    let log = RefCell::new(Vec::<String>::new());
    let status = Cell::new(0);
    let make = |rules: HashMap<String, RightDefinition>| {
        let log = &log;
        let status = &status;
        ProofVerifier {
            read: move |right: &CStr| -> Result<Option<RightDefinition>, &'static str> {
                log.borrow_mut()
                    .push(format!("read {}", right.to_str().unwrap()));
                Ok(rules.get(right.to_str().unwrap()).cloned())
            },
            copy: move |_: &[u8; EXTERNAL_FORM_LENGTH],
                        right: &CStr|
                  -> Result<i32, &'static str> {
                log.borrow_mut()
                    .push(format!("copy {}", right.to_str().unwrap()));
                Ok(status.get())
            },
        }
    };
    let gate = AuthorizationGate::new();
    let form = test_support::fresh_form();
    assert_eq!(gate.admit(Some(&form), &make(rules.clone())), Ok(()));
    let calls = log.take();
    assert_eq!(
        calls[0],
        format!("read {}", IDENTITY_RIGHT.to_str().unwrap())
    );
    assert_eq!(calls[1], format!("read {}", PROOF_RIGHT.to_str().unwrap()));
    assert_eq!(
        calls.last().unwrap(),
        &format!("copy {}", PROOF_RIGHT.to_str().unwrap())
    );
    assert_eq!(calls.iter().filter(|c| c.starts_with("copy ")).count(), 1);
    assert!(!calls
        .iter()
        .any(|c| c.contains("dev.aegis") && c.starts_with("copy")));
    assert_eq!(
        gate.admit(Some(&form), &make(rules.clone())),
        Err("identity_authorization_replayed")
    );
    // Each refusal comes before the copy, or is the copy's own.
    let mut weak = rules.clone();
    weak.insert(
        IDENTITY_RIGHT.to_str().unwrap().to_owned(),
        RightDefinition {
            password_only: None,
            ..registered_definition(IDENTITY_RIGHT)
        },
    );
    let mut absent = rules.clone();
    absent.remove(IDENTITY_RIGHT.to_str().unwrap());
    let mut proof = rules.clone();
    proof.get_mut(PROOF_RIGHT.to_str().unwrap()).unwrap().k_of_n = Some(2);
    for (rules, code) in [
        (weak, "identity_authorization_right_inadmissible"),
        (absent, "identity_authorization_right_unregistered"),
        (proof, "identity_authorization_proof_rule_unexpected"),
    ] {
        let form = test_support::fresh_form();
        assert_eq!(gate.admit(Some(&form), &make(rules)), Err(code));
        assert!(!log.take().iter().any(|c| c.starts_with("copy ")), "{code}");
        assert_eq!(
            gate.admit(Some(&form), &Lenient::default()),
            Err("identity_authorization_replayed")
        );
    }
    for (raw, code) in [
        (-60007, "identity_authorization_expired"),
        (-60005, "identity_authorization_denied"),
        (-60008, "identity_authorization_invalid"),
    ] {
        status.set(raw);
        let form = test_support::fresh_form();
        assert_eq!(gate.admit(Some(&form), &make(rules.clone())), Err(code));
        assert!(log.take().last().unwrap().starts_with("copy "));
    }
    assert_eq!(PROVIDER_COPY_RIGHTS, [PROOF_RIGHT]);
}

#[test]
fn identity_authorization_parser_judges_the_system_rules_read_only() {
    let Some(nonshared) = native_test::authd_reachable(read_right(c"authenticate-admin-nonshared"))
    else {
        return;
    };
    // Apple's own non-shared admin rule has the registered shape.
    let nonshared = nonshared.expect("authenticate-admin-nonshared is defined");
    assert_eq!(nonshared.class.as_deref(), Some("user"));
    assert_eq!(nonshared.shared, Some(false));
    assert!(right_admissible(&nonshared), "{nonshared:?}");
    // ...but it is no AEGIS rule: not password-only, no AEGIS prompt.
    assert!(!aegis_right_admissible(IDENTITY_RIGHT, &nonshared));
    // Shared, allow-everyone and delegating rules are not.
    for right in [c"authenticate-admin", c"config.add.", c"config.modify."] {
        let definition = read_right(right).unwrap().expect("system rule defined");
        assert!(!right_admissible(&definition), "{right:?}: {definition:?}");
    }
    assert!(read_right(c"config.modify.").unwrap().unwrap().escalating);
    assert_eq!(
        read_right(c"dev.aegis.macos.never-registered-right"),
        Ok(None)
    );
    // This Mac's proof rule has the shape the provider pins (fails loudly
    // on a macOS whose rule differs, before any installed run).
    assert_eq!(
        proof_rule_admitted(read_right),
        Ok(()),
        "{:?}",
        read_right(PROOF_RIGHT)
    );
}
