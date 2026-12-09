use super::*;

#[test]
fn identity_authorization_host_prompts_once_then_proves_before_making_a_form() {
    let host = FakeHost::new();
    let prompt = IdentityChange::Forget.prompt();
    let (_, form) = host_approve(&host, IDENTITY_RIGHT, Some(&prompt)).unwrap();
    assert_eq!(form, Some([0x42; EXTERNAL_FORM_LENGTH]));
    let identity = IDENTITY_RIGHT.to_str().unwrap();
    let proof = PROOF_RIGHT.to_str().unwrap();
    assert_eq!(
        *host.log.borrow(),
        [
            "create".to_owned(),
            format!("register {identity}"),
            format!("copy {identity} interactive=true prompt=true"),
            format!("copy {proof} interactive=false prompt=false"),
            "form".to_owned(),
        ]
    );
    // Registered already: no second registration, still one prompt.
    host.log.borrow_mut().clear();
    host_approve(&host, IDENTITY_RIGHT, Some(&prompt)).unwrap();
    assert_eq!(
        host.log
            .borrow()
            .iter()
            .filter(|c| c.contains("interactive=true"))
            .count(),
        1
    );
    assert!(!host.log.borrow().iter().any(|c| c.starts_with("register")));
    // The leak guard's right: one prompt, no proof, no form.
    let host = FakeHost::new();
    let (_, form) = host_approve(&host, FILTER_RIGHT, None).unwrap();
    assert_eq!(form, None);
    assert_eq!(
        host.log.borrow()[2..],
        [format!(
            "copy {} interactive=true prompt=false",
            FILTER_RIGHT.to_str().unwrap()
        )]
    );
}

#[test]
fn identity_authorization_host_refuses_before_any_prompt_or_without_proof() {
    let identity = IDENTITY_RIGHT.to_str().unwrap().to_owned();
    let prompted = |host: &FakeHost| {
        host.log
            .borrow()
            .iter()
            .any(|c| c.contains("interactive=true"))
    };
    let formed = |host: &FakeHost| host.log.borrow().iter().any(|c| c == "form");
    // An inadmissible identity rule (registered first by someone else).
    let host = FakeHost::new();
    host.rules.borrow_mut().insert(
        identity.clone(),
        RightDefinition {
            password_only: None,
            ..registered_definition(IDENTITY_RIGHT)
        },
    );
    assert_eq!(
        host_approve(&host, IDENTITY_RIGHT, None).err(),
        Some("identity_authorization_right_inadmissible")
    );
    assert!(!prompted(&host));
    // A registration that fails.
    let host = FakeHost {
        register: Err("x"),
        ..FakeHost::new()
    };
    assert_eq!(
        host_approve(&host, IDENTITY_RIGHT, None).err(),
        Some("identity_authorization_right_unregistered")
    );
    assert!(!prompted(&host));
    // An unexpected proof rule.
    let host = FakeHost::new();
    host.rules
        .borrow_mut()
        .get_mut(PROOF_RIGHT.to_str().unwrap())
        .unwrap()
        .k_of_n = Some(2);
    assert_eq!(
        host_approve(&host, IDENTITY_RIGHT, None).err(),
        Some("identity_authorization_proof_rule_unexpected")
    );
    assert!(!prompted(&host));
    // The prompt cancelled or denied; the proof failing after the prompt.
    for (prompt_status, proof_status, code) in [
        (-60006, 0, "identity_authorization_cancelled"),
        (-60005, 0, "identity_authorization_denied"),
        (-60007, 0, "identity_authorization_denied"),
        (0, -60007, "identity_authorization_unprovable"),
        (0, -60005, "identity_authorization_unprovable"),
    ] {
        let host = FakeHost {
            prompt_status,
            proof_status,
            ..FakeHost::new()
        };
        assert_eq!(host_approve(&host, IDENTITY_RIGHT, None).err(), Some(code));
        assert!(!formed(&host), "{code}");
    }
    // The filter right keeps its own codes.
    let host = FakeHost {
        prompt_status: -60006,
        ..FakeHost::new()
    };
    assert_eq!(
        host_approve(&host, FILTER_RIGHT, None).err(),
        Some("filter_authorization_cancelled")
    );
}

#[test]
fn identity_authorization_prompts_name_the_change_and_never_a_path() {
    let forget = IdentityChange::Forget.prompt();
    let renew = IdentityChange::Renew.prompt();
    let import =
        IdentityChange::import_of(std::path::Path::new("/Users/x/private/aegis-src 1")).prompt();
    let bare = IdentityChange::Import { source: None }.prompt();
    let texts: Vec<&str> = [&forget, &renew, &import, &bare]
        .iter()
        .map(|t| t.to_str().unwrap())
        .collect();
    assert!(texts[0].contains("forget-identity") && texts[0].contains("remove"));
    assert!(texts[1].contains("(renew)"));
    assert!(texts[2].contains("\"aegis-src 1\"") && !texts[2].contains("/Users"));
    assert!(texts[3].contains("(import)") && !texts[3].contains('"'));
    for text in &texts {
        assert!(
            text.is_ascii() && text.starts_with("Frivane will "),
            "{text}"
        );
        assert!(text.ends_with("only if you started this."), "{text}");
    }
    let names: std::collections::BTreeSet<_> = texts.iter().collect();
    assert_eq!(names.len(), 4);
    // A name that is long, a link-like path or not plain ASCII is left out.
    for dir in [
        "/a/".to_owned() + &"x".repeat(65),
        "/a/b\"c".into(),
        "/a/naïve".into(),
        "/".into(),
    ] {
        assert_eq!(
            IdentityChange::import_of(std::path::Path::new(&dir)),
            IdentityChange::Import { source: None },
            "{dir}"
        );
    }
}
