use super::*;
use std::cell::{Cell, RefCell};

fn legacy() -> Settings {
    let mut cfg = Settings {
        mode: Mode::Relay,
        ..Default::default()
    };
    cfg.ingress.primary = IngressPrimary::Socks5;
    cfg.ingress.allow_fallback = false;
    cfg.relay.server = "127.0.0.1:443".into();
    cfg.relay.auth_token = "0123456789abcdef".repeat(4);
    cfg
}

fn rendered(source: &Settings, root: &Path) -> Settings {
    let (bytes, _) = render_settings(&mut source.clone(), root, root).unwrap();
    toml::from_str(std::str::from_utf8(&bytes).unwrap()).unwrap()
}

#[test]
fn f49_upgrade_notification_does_not_change_legacy_rollback_schema() {
    let value = serde_json::to_value(Rollback {
        schema: 1,
        previous_root: PathBuf::from("previous-version"),
        previous_manifest: "fixture-manifest".into(),
    })
    .unwrap();
    assert_eq!(value.as_object().unwrap().len(), 3);
    assert!(value.get("socks_authentication").is_none());
}

#[test]
fn f49_noauth_upgrade_enables_password_and_notifies_without_disclosing_it() {
    let root = tempfile::tempdir().unwrap();
    let old = legacy();
    let next = rendered(&old, root.path());
    let password = next.socks.auth_token.as_deref().unwrap();
    assert_eq!(password.len(), 64);
    let events = RefCell::new(Vec::new());
    let records = RefCell::new(String::new());
    let result = finish_upgrade(
        &old,
        &next,
        &root.path().join("config/aegis.toml"),
        |notice| {
            assert!(notice.is_some());
            events.borrow_mut().push("private-config-write".to_owned());
            persist_migration(notice, |name, bytes| {
                records
                    .borrow_mut()
                    .push_str(std::str::from_utf8(bytes).unwrap());
                events.borrow_mut().push(name.to_owned());
                Ok(())
            })
        },
        || {
            events.borrow_mut().push("switch".to_owned());
            Ok(json!({"ok":true}))
        },
    )
    .unwrap();
    assert_eq!(
        *events.borrow(),
        [
            "private-config-write",
            "upgrade.json",
            "install.log",
            "switch"
        ]
    );
    let public = result.to_string();
    assert!(public.contains("SOCKS теперь с паролем"));
    assert!(public.contains("aegis.toml"));
    assert!(public.contains("программах-потребителях"));
    assert!(!public.contains(password));
    assert!(!records.borrow().contains(password));
    assert!(result["socks_authentication"]["rfc1929_enabled"] == true);
}

#[test]
fn f49_second_upgrade_preserves_password_and_does_not_repeat_migration() {
    let root = tempfile::tempdir().unwrap();
    let first = rendered(&legacy(), root.path());
    let second = rendered(&first, root.path());
    assert_eq!(first.socks.auth_token, second.socks.auth_token);
    let result = finish_upgrade(
        &first,
        &second,
        &root.path().join("config/aegis.toml"),
        |notice| {
            assert!(notice.is_none());
            Ok(())
        },
        || Ok(json!({"ok":true})),
    )
    .unwrap();
    assert!(result.get("socks_authentication").is_none());
}

#[test]
fn f49_missing_password_and_failed_private_writes_never_switch_service() {
    let root = tempfile::tempdir().unwrap();
    let old = legacy();
    let persisted = Cell::new(false);
    let switched = Cell::new(false);
    let result = finish_upgrade(
        &old,
        &old,
        &root.path().join("config/aegis.toml"),
        |_| {
            persisted.set(true);
            Ok(())
        },
        || {
            switched.set(true);
            Ok(json!({"ok":true}))
        },
    );
    assert!(result.is_err());
    assert!(!persisted.get() && !switched.get());
    let next = rendered(&old, root.path());
    for failed in ["config/aegis.toml", "upgrade.json", "install.log"] {
        let result = finish_upgrade(
            &old,
            &next,
            &root.path().join("config/aegis.toml"),
            |notice| {
                if failed == "config/aegis.toml" {
                    return Err(invalid("injected private config write failure"));
                }
                persist_migration(notice, |name, _| {
                    if name == failed {
                        return Err(invalid("injected private metadata write failure"));
                    }
                    Ok(())
                })
            },
            || {
                switched.set(true);
                Ok(json!({"ok":true}))
            },
        );
        assert!(result.is_err());
        assert!(!switched.get());
    }
}

#[test]
fn f49_only_explicit_disclosure_result_contains_the_private_password() {
    let root = tempfile::tempdir().unwrap();
    let next = rendered(&legacy(), root.path());
    let config = root.path().join("config/aegis.toml");
    let shown = reveal(&next, &config).unwrap();
    assert_eq!(shown["password"].as_str(), next.socks.auth_token.as_deref());
    assert_eq!(shown["username"].as_str(), Some("aegis"));
    let ordinary = notice(&legacy(), &next, &config).unwrap().unwrap();
    assert!(!serde_json::to_string(&ordinary)
        .unwrap()
        .contains(next.socks.auth_token.as_deref().unwrap()));
}
