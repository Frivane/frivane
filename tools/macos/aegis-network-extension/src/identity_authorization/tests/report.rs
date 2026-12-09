use super::*;

// ---------------------------------------------------------------------------
// CHG-2026-11-12-24: the refusal report names each failed check and every
// raw field (friend 1: AEGIS 58 on macOS 27.0.1, no prompt, no detail).

type Weaken = fn(&mut RightDefinition);

/// Every single weakening the admission refuses, with the report token it
/// must produce.
fn weakenings() -> Vec<(&'static str, Weaken, &'static str)> {
    let cases: [(&str, Weaken, &str); 19] = [
        (
            "class allow",
            |d| d.class = Some("allow".into()),
            "class:allow",
        ),
        ("class absent", |d| d.class = None, "class:absent"),
        (
            "group staff",
            |d| d.group = Some("staff".into()),
            "group:staff",
        ),
        ("group absent", |d| d.group = None, "group:absent"),
        ("shared", |d| d.shared = Some(true), "shared:true"),
        ("shared absent", |d| d.shared = None, "shared:absent"),
        (
            "timeout long",
            |d| d.timeout = Some(RIGHT_TIMEOUT_SECS + 1),
            "timeout:31",
        ),
        ("timeout negative", |d| d.timeout = Some(-1), "timeout:-1"),
        ("timeout absent", |d| d.timeout = None, "timeout:absent"),
        (
            "no authentication",
            |d| d.authenticate_user = Some(false),
            "authenticate-user:false",
        ),
        ("root", |d| d.allow_root = Some(true), "allow-root:true"),
        (
            "session owner",
            |d| d.session_owner = Some(true),
            "session-owner:true",
        ),
        ("delegated", |d| d.escalating = true, "escalating:present"),
        ("malformed", |d| d.malformed = true, "malformed:present"),
        (
            "password-only absent",
            |d| d.password_only = None,
            "password-only:absent",
        ),
        (
            "password-only false",
            |d| d.password_only = Some(false),
            "password-only:false",
        ),
        (
            "no prompt",
            |d| d.default_prompt = None,
            "default-prompt:absent",
        ),
        (
            "another prompt",
            |d| d.default_prompt = Some("approve a routine update".into()),
            "default-prompt:other",
        ),
        (
            "a prompt copy that differs",
            |d| d.prompt_differs = true,
            "default-prompt:differs",
        ),
    ];
    cases.to_vec()
}

#[test]
fn identity_authorization_failures_are_empty_exactly_when_admissible() {
    for right in [IDENTITY_RIGHT, FILTER_RIGHT, GATEWAY_RIGHT] {
        let registered = registered_definition(right);
        assert!(
            admission_failures(right, &registered).is_empty(),
            "{right:?}"
        );
        let cases = weakenings();
        for (name, weaken, token) in &cases {
            let mut definition = registered.clone();
            weaken(&mut definition);
            let failed = admission_failures(right, &definition);
            assert_eq!(failed, vec![token.to_string()], "{right:?} {name}");
            assert!(!aegis_right_admissible(right, &definition), "{name}");
        }
        // Any two weakenings: both named, in check order, never admissible.
        for (first, weaken_first, token_first) in &cases {
            for (second, weaken_second, token_second) in &cases {
                let mut definition = registered.clone();
                weaken_first(&mut definition);
                weaken_second(&mut definition);
                let failed = admission_failures(right, &definition);
                assert_eq!(
                    failed.is_empty(),
                    aegis_right_admissible(right, &definition),
                    "{first} + {second}"
                );
                for token in [token_first, token_second] {
                    let field = token.split(':').next().unwrap();
                    assert!(
                        failed.iter().any(|item| item.starts_with(field)),
                        "{first} + {second}: {failed:?}"
                    );
                }
            }
        }
        // Stricter than registered is admissible and reports nothing.
        let stricter = RightDefinition {
            timeout: Some(0),
            authenticate_user: None,
            allow_root: None,
            session_owner: None,
            ..registered.clone()
        };
        assert!(admission_failures(right, &stricter).is_empty());
    }
    // The identity rule never stands in for the filter's: the prompt differs.
    assert_eq!(
        admission_failures(FILTER_RIGHT, &registered_definition(IDENTITY_RIGHT)),
        vec!["default-prompt:other".to_string()]
    );
}

/// The owner's admissible rule (macOS 26.5.2, registered by AEGIS 30 on
/// 26 Oct), key for key and type for type as `security authorizationdb
/// read dev.aegis.macos.identity-change` showed it on 12 Nov.
fn owner_rule_entries() -> Vec<(&'static str, Value<'static>)> {
    use Value::*;
    vec![
        ("allow-root", Flag(false)),
        ("authenticate-user", Flag(true)),
        ("class", Text("user")),
        (
            "comment",
            Text("AEGIS: an administrator types a password to approve each identity change."),
        ),
        ("created", Real(814_736_018.120_703)),
        (
            "default-prompt",
            Prompts(&[("", "change the AEGIS VPN device identity")]),
        ),
        ("group", Text("admin")),
        ("identifier", Text("dev.aegis.macos")),
        ("modified", Real(814_736_018.120_703)),
        ("password-only", Flag(true)),
        (
            "requirement",
            Text("identifier \"dev.aegis.macos\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = ABCDE12345"),
        ),
        ("session-owner", Flag(false)),
        ("shared", Flag(false)),
        ("timeout", Number(30)),
        ("tries", Number(10_000)),
        ("version", Number(0)),
    ]
}

/// Owner entries with `dropped` removed and `added` appended, in that order.
/// `added` may borrow a local. The `drop_keys` closure cannot: its argument
/// is `Value<'static>`.
fn owner_entries_plus<'a>(
    dropped: &[&str],
    added: Vec<(&'a str, Value<'a>)>,
) -> (RightDefinition, RuleShape) {
    let mut entries: Vec<(&'a str, Value<'a>)> = Vec::new();
    for (key, value) in owner_rule_entries() {
        if !dropped.contains(&key) {
            entries.push((key, value));
        }
    }
    entries.extend(added);
    native_test::parse_entries_shaped(&entries)
}

#[test]
fn identity_authorization_report_names_the_failed_fields_and_raw_values() {
    let (owner, shape) = native_test::parse_entries_shaped(&owner_rule_entries());
    assert!(aegis_right_admissible(IDENTITY_RIGHT, &owner));
    assert_eq!(
        shape.keys,
        [
            "allow-root",
            "authenticate-user",
            "class",
            "comment",
            "created",
            "default-prompt",
            "group",
            "identifier",
            "modified",
            "password-only",
            "requirement",
            "session-owner",
            "shared",
            "timeout",
            "tries",
            "version",
        ]
    );
    assert_eq!(shape.prompt_langs, ["\"\""]);
    assert!(shape.malformed.is_empty());
    let line = rule_report(IDENTITY_RIGHT, Ok(Some((owner.clone(), shape.clone()))));
    assert!(
        line.starts_with("authorization_rule right=dev.aegis.macos.identity-change state=admitted failed=- keys=allow-root,authenticate-user,class,comment,created,default-prompt,group,identifier,modified,password-only,requirement,session-owner,shared,timeout,tries,version prompt_langs=\"\" malformed_keys=- "),
        "{line}"
    );
    assert!(line.ends_with("class=user group=admin shared=false timeout=30 authenticate-user=true allow-root=false session-owner=false password-only=true default-prompt=ours prompt_copies=none"), "{line}");
    assert_eq!(line.lines().count(), 1);

    // macOS 27 shapes this report must tell apart at once: a dropped or
    // renamed password-only, false flags left out, equal prompt copies, a
    // copy that differs, new keys, and a timeout or flag of another type.
    use Value::*;
    let drop_keys = |dropped: &[&str], added: Vec<(&'static str, Value<'static>)>| {
        let mut entries: Vec<_> = owner_rule_entries()
            .into_iter()
            .filter(|(key, _)| !dropped.contains(key))
            .collect();
        entries.extend(added);
        native_test::parse_entries_shaped(&entries)
    };
    let (equal_def, equal_shape) = drop_keys(
        &["default-prompt"],
        vec![(
            "default-prompt",
            Prompts(&[
                ("", "change the AEGIS VPN device identity"),
                ("en", "change the AEGIS VPN device identity"),
                ("ru", "change the AEGIS VPN device identity"),
            ]),
        )],
    );
    let equal_line = rule_report(IDENTITY_RIGHT, Ok(Some((equal_def, equal_shape))));
    assert!(equal_line.contains(" state=admitted "), "{equal_line}");
    assert!(
        equal_line.contains("prompt_langs=\"\",en,ru"),
        "{equal_line}"
    );
    assert!(equal_line.contains("prompt_copies=equal"), "{equal_line}");
    assert!(equal_line.contains("default-prompt=ours"), "{equal_line}");
    assert!(
        !equal_line.contains("default-prompt:differs"),
        "{equal_line}"
    );
    let filter_text = right_text(FILTER_RIGHT).0.to_str().unwrap();
    // Not a temporary inside `drop_keys`: that closure takes `Value<'static>`,
    // and this array borrows `filter_text` (E0716). The local outlives the parse.
    let filter_prompts = [("", filter_text), ("en", filter_text), ("ru", filter_text)];
    let (filter_copies, filter_shape) = owner_entries_plus(
        &["default-prompt"],
        vec![("default-prompt", Prompts(&filter_prompts))],
    );
    assert!(aegis_right_admissible(FILTER_RIGHT, &filter_copies));
    let filter_line = rule_report(FILTER_RIGHT, Ok(Some((filter_copies, filter_shape))));
    assert!(filter_line.contains(" state=admitted "), "{filter_line}");
    assert!(filter_line.contains("prompt_copies=equal"), "{filter_line}");
    let cases: Vec<((RightDefinition, RuleShape), &str, &[&str])> = vec![
        (
            drop_keys(&["password-only"], vec![("password-only-v2", Flag(true))]),
            "failed=password-only:absent ",
            &["keys=allow-root,authenticate-user,class,comment,created,default-prompt,group,identifier,modified,password-only-v2,", "password-only=absent"],
        ),
        (
            drop_keys(&["shared", "allow-root", "session-owner"], vec![]),
            "failed=shared:absent ",
            &["shared=absent", "allow-root=absent", "session-owner=absent"],
        ),
        (
            drop_keys(
                &["default-prompt"],
                vec![(
                    "default-prompt",
                    Prompts(&[
                        ("", "change the AEGIS VPN device identity"),
                        ("en", "change the Frivane VPN device identitx"),
                    ]),
                )],
            ),
            "failed=default-prompt:differs ",
            &["prompt_langs=\"\",en ", "default-prompt=ours", "prompt_copies=differs"],
        ),
        (
            drop_keys(&[], vec![("mechanisms", List(&[]))]),
            "failed=escalating:present ",
            &["keys=allow-root,authenticate-user,class,comment,created,default-prompt,group,identifier,mechanisms,modified,"],
        ),
        (
            drop_keys(&["timeout"], vec![("timeout", Real(30.5))]),
            "failed=timeout:absent,malformed:present ",
            &["malformed_keys=timeout ", "timeout=absent"],
        ),
        (
            drop_keys(&["timeout"], vec![("timeout", Text("30"))]),
            "failed=timeout:absent,malformed:present ",
            &["malformed_keys=timeout ", "timeout=absent"],
        ),
        (
            drop_keys(&["default-prompt"], vec![("default-prompt", Prompts(&[("", "ändern: «Frivane» identity\n")]))]),
            "failed=default-prompt:other ",
            &["default-prompt=other:ändern?_«Frivane»_identity_"],
        ),
    ];
    for ((definition, shape), failed, needles) in cases {
        let line = rule_report(IDENTITY_RIGHT, Ok(Some((definition, shape))));
        assert!(line.contains(" state=inadmissible "), "{line}");
        assert!(line.contains(failed), "{failed}: {line}");
        assert!(!line.contains("identitx"), "{line}");
        for needle in needles {
            assert!(line.contains(needle), "{needle}: {line}");
        }
        assert_eq!(line.lines().count(), 1, "{line}");
        // The menu's reader finds the line and its two words.
        let stderr = format!(
            "enroll_progress=approving\n{line}\nidentity_authorization_right_inadmissible\n"
        );
        let read = crate::menu_model::authorization_rule_line(&stderr).unwrap();
        assert_eq!(
            crate::menu_model::field(&read, "state"),
            Some("inadmissible")
        );
        assert_eq!(
            crate::menu_model::stderr_code(&stderr).as_deref(),
            Some("identity_authorization_right_inadmissible")
        );
    }
    // A whole-number real timeout reads as that integer (no refusal).
    let (real_timeout, _) = drop_keys(&["timeout"], vec![("timeout", Real(30.0))]);
    assert_eq!(real_timeout.timeout, Some(30));
    assert!(aegis_right_admissible(IDENTITY_RIGHT, &real_timeout));
    assert_eq!(
        rule_report(GATEWAY_RIGHT, Ok(None)),
        "authorization_rule right=dev.aegis.macos.gateway-change state=unregistered failed=-"
    );
    assert_eq!(
        rule_report(FILTER_RIGHT, Err("identity_authorization_unavailable")),
        "authorization_rule right=dev.aegis.macos.leak-guard-change state=unavailable failed=-"
    );
    // A definition that is not a dictionary at all.
    let (not_a_dictionary, shape) = {
        let text = Cf::string(c"user").unwrap();
        parse_shaped(text.0).unwrap()
    };
    let line = rule_report(IDENTITY_RIGHT, Ok(Some((not_a_dictionary, shape))));
    assert!(line.contains("malformed_keys=definition "), "{line}");
}

#[test]
fn identity_authorization_proof_report_names_each_delegate() {
    let shaped = |rules: &HashMap<String, RightDefinition>| {
        let rules = rules.clone();
        move |right: &CStr| -> ShapedRead {
            Ok(rules
                .get(right.to_str().unwrap())
                .cloned()
                .map(|definition| (definition, RuleShape::default())))
        }
    };
    let apple = apple_rules();
    let line = proof_report(shaped(&apple));
    assert!(
        line.starts_with("authorization_rule right=system.services.systemconfiguration.network state=admitted failed=- "),
        "{line}"
    );
    assert!(
        line.contains(" class=rule k-of-n=1 delegates=is-root:admitted,entitled:admitted,_mbsetupuser-nonshared:admitted,authenticate-admin-nonshared:admitted mechanisms=absent"),
        "{line}"
    );
    let mut shared_admin = apple.clone();
    shared_admin.get_mut(PROOF_ADMIN_DELEGATE).unwrap().shared = Some(true);
    shared_admin.remove("is-root");
    let line = proof_report(shaped(&shared_admin));
    assert!(line.contains(" state=unexpected "), "{line}");
    assert!(line.contains("is-root:absent,"), "{line}");
    assert!(
        line.contains("authenticate-admin-nonshared:refused"),
        "{line}"
    );
    let unavailable = |_: &CStr| -> ShapedRead { Err("identity_authorization_unavailable") };
    assert!(proof_report(unavailable).contains(" state=unavailable "));
}

#[test]
fn identity_authorization_refusal_report_only_for_a_rule_refusal() {
    for code in [
        "identity_authorization_cancelled",
        "identity_authorization_denied",
        "identity_authorization_timeout",
        "identity_authorization_unavailable",
        "identity_authorization_unprovable",
        "filter_authorization_cancelled",
        "gateway_authorization_denied",
        "other_authorization_right_inadmissible",
        "",
    ] {
        assert_eq!(refusal_report(code), None, "{code}");
    }
    // Read-only native reads of this Mac's database: whatever the state,
    // one line naming the right (never a write, never a prompt).
    for (code, right) in [
        (
            "identity_authorization_right_inadmissible",
            "dev.aegis.macos.identity-change",
        ),
        (
            "identity_authorization_right_unregistered",
            "dev.aegis.macos.identity-change",
        ),
        (
            "filter_authorization_right_inadmissible",
            "dev.aegis.macos.leak-guard-change",
        ),
        (
            "gateway_authorization_right_unregistered",
            "dev.aegis.macos.gateway-change",
        ),
        (
            "identity_authorization_proof_rule_unexpected",
            "system.services.systemconfiguration.network",
        ),
    ] {
        let line = refusal_report(code).unwrap();
        assert!(
            line.starts_with(&format!("authorization_rule right={right} state=")),
            "{line}"
        );
        assert_eq!(line.lines().count(), 1);
    }
}

#[test]
fn identity_authorization_registered_cf_definition_has_the_owner_rules_keys() {
    let definition = registered_cf_definition(IDENTITY_RIGHT).expect("definition");
    let (parsed, shape) = parse_shaped(definition.0).expect("parse");
    assert!(right_admissible(&parsed));
    // authd adds default-prompt (from the description), created, modified,
    // identifier, requirement and version; every other key of the owner's
    // rule is ours.
    let owner: Vec<&str> = owner_rule_entries().iter().map(|(key, _)| *key).collect();
    for key in &shape.keys {
        assert!(owner.contains(&key.as_str()), "{key}");
    }
    for key in owner {
        let added = [
            "default-prompt",
            "created",
            "modified",
            "identifier",
            "requirement",
            "version",
        ];
        if !added.contains(&key) {
            assert!(shape.keys.iter().any(|ours| ours == key), "{key}");
        }
    }
}
