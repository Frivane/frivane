use super::*;

#[test]
fn gateway_authorization_host_prompts_once_and_makes_a_form_without_proof() {
    let host = FakeHost::new();
    let prompt = GatewayChange::Enable {
        interface: "bridge100".into(),
        russian: false,
    }
    .prompt();
    let (_, form) = host_approve(&host, GATEWAY_RIGHT, Some(&prompt)).unwrap();
    assert_eq!(form, Some([0x42; EXTERNAL_FORM_LENGTH]));
    let gateway = GATEWAY_RIGHT.to_str().unwrap();
    assert_eq!(
        *host.log.borrow(),
        [
            "create".to_owned(),
            format!("register {gateway}"),
            format!("copy {gateway} interactive=true prompt=true"),
            "form".to_owned(),
        ]
    );
    // Its own refusal codes, before any prompt for a weak rule.
    let host = FakeHost::new();
    host.rules.borrow_mut().insert(
        gateway.to_owned(),
        RightDefinition {
            shared: Some(true),
            ..registered_definition(GATEWAY_RIGHT)
        },
    );
    assert_eq!(
        host_approve(&host, GATEWAY_RIGHT, None).err(),
        Some("gateway_authorization_right_inadmissible")
    );
    assert!(!host
        .log
        .borrow()
        .iter()
        .any(|c| c.contains("interactive=true")));
    for (status, code) in [
        (-60006, "gateway_authorization_cancelled"),
        (-60005, "gateway_authorization_denied"),
    ] {
        let host = FakeHost {
            prompt_status: status,
            ..FakeHost::new()
        };
        assert_eq!(host_approve(&host, GATEWAY_RIGHT, None).err(), Some(code));
        assert!(!host.log.borrow().iter().any(|c| c == "form"));
    }
    // The right is distinct and registered password-only for admins.
    assert_ne!(GATEWAY_RIGHT, FILTER_RIGHT);
    assert_ne!(GATEWAY_RIGHT, IDENTITY_RIGHT);
    let definition = registered_definition(GATEWAY_RIGHT);
    assert!(aegis_right_admissible(GATEWAY_RIGHT, &definition));
    assert_eq!(definition.password_only, Some(true));
    assert_eq!(definition.group.as_deref(), Some("admin"));
}

#[test]
fn gateway_authorization_helper_verifies_rule_then_copies_once() {
    let rules = RefCell::new(HashMap::from([(
        GATEWAY_RIGHT.to_str().unwrap().to_owned(),
        registered_definition(GATEWAY_RIGHT),
    )]));
    let status = Cell::new(0);
    let copies = Cell::new(0);
    let verifier = || GatewayVerifier {
        read: |right: &CStr| Ok(rules.borrow().get(right.to_str().unwrap()).cloned()),
        copy: |_: &[u8; EXTERNAL_FORM_LENGTH], right: &CStr| {
            assert_eq!(right, GATEWAY_RIGHT);
            copies.set(copies.get() + 1);
            Ok(status.get())
        },
    };
    let gate = AuthorizationGate::new();
    let form = test_support::fresh_form();
    assert_eq!(gate.admit(Some(&form), &verifier()), Ok(()));
    // Spent: a replay is refused before any copy.
    assert_eq!(
        gate.admit(Some(&form), &verifier()).map_err(gateway_code),
        Err("gateway_authorization_replayed")
    );
    assert_eq!(copies.get(), 1);
    assert_eq!(
        gate.admit(None, &verifier()).map_err(gateway_code),
        Err("gateway_authorization_missing")
    );
    assert_eq!(
        gate.admit(Some(&[1u8; 3]), &verifier())
            .map_err(gateway_code),
        Err("gateway_authorization_malformed")
    );
    // Denied by authd.
    status.set(-60005);
    assert_eq!(
        gate.admit(Some(&test_support::fresh_form()), &verifier()),
        Err("gateway_authorization_denied")
    );
    // A weak rule someone registered first is refused before the copy.
    rules.borrow_mut().insert(
        GATEWAY_RIGHT.to_str().unwrap().to_owned(),
        RightDefinition {
            allow_root: Some(true),
            ..registered_definition(GATEWAY_RIGHT)
        },
    );
    let before = copies.get();
    assert_eq!(
        gate.admit(Some(&test_support::fresh_form()), &verifier()),
        Err("gateway_authorization_right_inadmissible")
    );
    assert_eq!(copies.get(), before);
    rules.borrow_mut().clear();
    assert_eq!(
        gate.admit(Some(&test_support::fresh_form()), &verifier()),
        Err("gateway_authorization_right_unregistered")
    );
}

#[test]
fn gateway_authorization_prompts_name_the_bridge_only() {
    let english = GatewayChange::Enable {
        interface: "bridge100".into(),
        russian: false,
    }
    .prompt();
    let russian = GatewayChange::Enable {
        interface: "bridge100".into(),
        russian: true,
    }
    .prompt();
    let odd = GatewayChange::Enable {
        interface: "/etc/pf.conf".into(),
        russian: false,
    }
    .prompt();
    let off = GatewayChange::Disable { russian: false }.prompt();
    let off_ru = GatewayChange::Disable { russian: true }.prompt();
    let english = english.to_str().unwrap();
    assert!(english.contains("(bridge100)") && english.contains("forwards nothing else"));
    assert!(russian.to_str().unwrap().contains("(bridge100)"));
    assert!(!odd.to_str().unwrap().contains("pf.conf"));
    assert!(off.to_str().unwrap().contains("stop sharing"));
    assert!(off_ru.to_str().unwrap().contains("перестанет"));
    let (description, comment) = right_text(GATEWAY_RIGHT);
    assert!(description.to_str().unwrap().contains("local network"));
    assert!(comment.to_str().unwrap().starts_with("AEGIS:"));
}
