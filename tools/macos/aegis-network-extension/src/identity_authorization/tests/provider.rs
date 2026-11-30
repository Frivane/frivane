use super::*;

#[test]
fn identity_authorization_missing_or_malformed_is_refused_before_verification() {
    let gate = AuthorizationGate::new();
    let verifier = Lenient::default();
    assert_eq!(
        gate.admit(None, &verifier),
        Err("identity_authorization_missing")
    );
    for bytes in [
        &[][..],
        &[1; EXTERNAL_FORM_LENGTH - 1][..],
        &[1; EXTERNAL_FORM_LENGTH + 1][..],
        &[0; EXTERNAL_FORM_LENGTH][..],
    ] {
        assert_eq!(
            gate.admit(Some(bytes), &verifier),
            Err("identity_authorization_malformed"),
            "{} bytes",
            bytes.len()
        );
    }
    assert_eq!(verifier.calls.get(), 0);
    assert_eq!(gate.spent(), 0);
}

#[test]
fn identity_authorization_valid_form_is_accepted_once_and_its_replay_refused() {
    let gate = AuthorizationGate::new();
    let authority = FakeAuthority::new(30);
    let form = authority.issue();
    assert_eq!(gate.admit(Some(&form), &authority), Ok(()));
    assert_eq!(
        gate.admit(Some(&form), &authority),
        Err("identity_authorization_replayed")
    );
    // The replay never reached the authority.
    assert_eq!(authority.calls.get(), 1);
    // Even a verifier that would admit it again is never asked.
    let lenient = Lenient::default();
    let other = authority.issue();
    assert_eq!(gate.admit(Some(&other), &lenient), Ok(()));
    assert_eq!(
        gate.admit(Some(&other), &lenient),
        Err("identity_authorization_replayed")
    );
    assert_eq!(lenient.calls.get(), 1);
    // A second gate (a restarted provider) still meets the destroyed rights.
    assert_eq!(
        AuthorizationGate::new().admit(Some(&form), &authority),
        Err("identity_authorization_invalid")
    );
}

#[test]
fn identity_authorization_invalid_or_expired_form_is_refused_and_spent() {
    let gate = AuthorizationGate::new();
    let authority = FakeAuthority::new(30);
    // Never issued (forged, or another host's destroyed reference).
    let forged = [0x5A; EXTERNAL_FORM_LENGTH];
    assert_eq!(
        gate.admit(Some(&forged), &authority),
        Err("identity_authorization_invalid")
    );
    let late = authority.issue();
    authority.now.set(authority.now.get() + 30);
    assert_eq!(
        gate.admit(Some(&late), &authority),
        Err("identity_authorization_expired")
    );
    // A refused form is spent too: presenting it again is a replay.
    for form in [forged, late] {
        assert_eq!(
            gate.admit(Some(&form), &Lenient::default()),
            Err("identity_authorization_replayed")
        );
    }
    // Just inside the lifetime is admitted.
    let fresh = authority.issue();
    authority.now.set(authority.now.get() + 29);
    assert_eq!(gate.admit(Some(&fresh), &authority), Ok(()));
}

#[test]
fn identity_authorization_gate_remembers_a_bounded_number_of_digests() {
    let gate = AuthorizationGate::new();
    let verifier = Lenient::default();
    let form = |index: usize| {
        let mut form = [0xC3; EXTERNAL_FORM_LENGTH];
        form[..8].copy_from_slice(&(index as u64).to_be_bytes());
        form
    };
    for index in 0..=MAX_SPENT_FORMS {
        assert_eq!(gate.admit(Some(&form(index)), &verifier), Ok(()));
    }
    assert_eq!(gate.spent(), MAX_SPENT_FORMS);
    // The newest is remembered; only the oldest was evicted.
    assert_eq!(
        gate.admit(Some(&form(MAX_SPENT_FORMS)), &verifier),
        Err("identity_authorization_replayed")
    );
    assert_eq!(
        gate.admit(Some(&form(1)), &verifier),
        Err("identity_authorization_replayed")
    );
    assert_eq!(gate.admit(Some(&form(0)), &verifier), Ok(()));
}

/// v30: the AEGIS rights need a password-only rule with exactly their own
/// prompt; the v26 to v29 shape (Touch ID allowed) is refused.
#[test]
fn identity_authorization_aegis_rights_need_password_only_and_their_own_prompt() {
    for right in [IDENTITY_RIGHT, FILTER_RIGHT] {
        let registered = registered_definition(right);
        assert!(aegis_right_admissible(right, &registered), "{right:?}");
        assert_eq!(host_right_admitted(right, Some(&registered)), Ok(()));
        let other = if right == IDENTITY_RIGHT {
            FILTER_RIGHT
        } else {
            IDENTITY_RIGHT
        };
        type Weaken = fn(&mut RightDefinition);
        let weakened: [(&str, Weaken); 6] = [
            ("v26 shape: no password-only", |d| d.password_only = None),
            ("password-only false", |d| d.password_only = Some(false)),
            ("no prompt", |d| d.default_prompt = None),
            ("another prompt", |d| {
                d.default_prompt = Some("approve a routine update".into())
            }),
            ("a prompt copy that differs", |d| d.prompt_differs = true),
            ("shared", |d| d.shared = Some(true)),
        ];
        for (name, weaken) in weakened {
            let mut definition = registered.clone();
            weaken(&mut definition);
            assert!(!aegis_right_admissible(right, &definition), "{name}");
        }
        // One right's rule never stands in for the other's.
        assert!(!aegis_right_admissible(
            other,
            &registered_definition(right)
        ));
    }
    assert_ne!(IDENTITY_RIGHT, LEGACY_IDENTITY_RIGHT);
    assert_ne!(FILTER_RIGHT, LEGACY_FILTER_RIGHT);
    assert_ne!(IDENTITY_RIGHT, FILTER_RIGHT);
    for legacy in LEGACY_AUTHORIZATION_KEYS {
        assert_ne!(legacy, AUTHORIZATION_KEY);
    }
}

/// Source pins: the provider copies only `PROOF_RIGHT`, never writes the
/// authorization database or asks for interaction, and S23 renewal never
/// touches Authorization Services.
#[test]
fn identity_authorization_provider_never_writes_or_prompts() {
    let source = concat!(
        include_str!("../../identity_authorization.rs"),
        include_str!("../native.rs"),
        include_str!("../host.rs")
    );
    let provider = source
        .split("// Provider side.")
        .nth(1)
        .and_then(|rest| rest.split("// Host side.").next())
        .unwrap();
    for forbidden in [
        "write_right",
        "AuthorizationRightSet",
        "FLAG_INTERACTION_ALLOWED",
        "IDENTITY_RIGHT",
    ] {
        assert!(!provider.contains(forbidden), "{forbidden}");
    }
    let verifier = source
        .split("impl<R, C> FormVerifier for ProofVerifier<R, C>")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .unwrap();
    assert!(verifier.contains("for right in PROVIDER_COPY_RIGHTS"));
    assert!(!verifier.contains("write_right") && !verifier.contains("register"));
    let xpc = include_str!("../../provider_xpc.rs");
    for forbidden in [
        "approve_identity_change",
        "approve_filter_weakening",
        "write_right",
    ] {
        assert!(!xpc.contains(forbidden), "{forbidden}");
    }
    let renewal = include_str!("../../identity_renewal.rs");
    for forbidden in ["Authorization", "identity_authorization", "authorization::"] {
        assert!(!renewal.contains(forbidden), "{forbidden}");
    }
}

/// The regression test v26 lacked: the shipped App Sandbox profile lets a
/// network-extension holder obtain every right the provider copies, and no
/// AEGIS right.
#[test]
fn identity_authorization_the_sandbox_profile_allows_every_provider_right() {
    let Ok(profile) = std::fs::read_to_string("/System/Library/Sandbox/Profiles/application.sb")
    else {
        eprintln!("application.sb absent: sandbox profile pin not run here");
        return;
    };
    // Each balanced `(when ...` form whose condition names the entitlement.
    let mut clauses = Vec::new();
    for (start, _) in profile.match_indices("(when ") {
        let mut depth = 0usize;
        let mut end = None;
        for (offset, byte) in profile[start..].bytes().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + offset + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let clause = &profile[start..end.unwrap()];
        let condition = clause.split("(allow").next().unwrap();
        if condition.contains("(entitlement \"com.apple.developer.networking.networkextension\")") {
            clauses.push(clause);
        }
    }
    for right in PROVIDER_COPY_RIGHTS {
        let name = format!("(right-name \"{}\")", right.to_str().unwrap());
        assert!(
            clauses.iter().any(|clause| clause
                .split("(allow authorization-right-obtain")
                .skip(1)
                .any(|allowed| allowed.contains(&name))),
            "{name} is not allowed for network-extension holders"
        );
    }
    assert!(!profile.contains("dev.aegis"));
}

#[test]
fn identity_authorization_native_form_without_a_live_credential_is_expired() {
    if unsafe { libc::geteuid() } == 0 {
        return; // is-root grants a root creator without a credential
    }
    // Garbage that no authd reference has: not a reference at all (and
    // refused just the same when authd refuses this binary).
    assert!(!matches!(
        copy_external(&[0x7E; EXTERNAL_FORM_LENGTH], PROOF_RIGHT),
        Ok(0)
    ));
    let Some((form, _held)) = native_test::uncredentialed_form() else {
        return;
    };
    // A real reference with no credential, checked without interaction (no
    // prompt can appear): for this unsandboxed, non-root creator only the
    // missing credential refuses it, never the sandbox.
    let status = copy_external(&form, PROOF_RIGHT).unwrap();
    assert_eq!(
        proof_status(status),
        Err("identity_authorization_expired"),
        "status {status}"
    );
    // Through the gate with the native verifier: refused once, then a
    // replay (the identity rule may be unregistered on this Mac).
    let gate = AuthorizationGate::new();
    let (form, _held) = native_test::uncredentialed_form().unwrap();
    assert!(gate.admit(Some(&form), &native_verifier()).is_err());
    assert_eq!(
        gate.admit(Some(&form), &native_verifier()),
        Err("identity_authorization_replayed")
    );
}
