//! Контракт пользовательских исключений Android, без JNI и телефона.
use aegis_client::android_split_tunnel::{entries, load, save, tunnel_packages};
use serde_json::{json, Value};
use tempfile::tempdir;

fn catalog() -> String {
    json!([
        {"package": "org.aegis.android", "uid": 10100, "system": false},
        {"package": "com.example.bank", "uid": 10101, "system": false},
        {"package": "ru.oneme.app", "uid": 10102, "system": false},
        {"package": "com.vendor.network", "uid": 10103, "system": true},
        {"package": "com.vendor.core", "uid": 1000, "system": false},
        {"package": "com.example.shared", "uid": 10100, "system": false},
        {"package": "com.example.one", "uid": 10104, "system": false},
        {"package": "com.example.two", "uid": 10104, "system": false}
    ])
    .to_string()
}

#[test]
fn first_launch_excludes_nothing_even_when_suggestions_are_installed() {
    let dir = tempdir().unwrap();
    assert!(load(dir.path()).unwrap().is_empty());
    assert!(tunnel_packages(dir.path(), &catalog()).unwrap().is_empty());
    let view = entries(dir.path(), &catalog()).unwrap();
    let max = view
        .as_array()
        .unwrap()
        .iter()
        .find(|app| app["package"] == "ru.oneme.app")
        .unwrap();
    assert_eq!(max["suggested"], true);
    assert_eq!(max["selected"], false);
}

#[test]
fn selection_survives_reload_is_sorted_and_can_be_cleared() {
    let dir = tempdir().unwrap();
    save(
        dir.path(),
        &catalog(),
        r#"["ru.oneme.app","com.example.bank","ru.oneme.app"]"#,
    )
    .unwrap();
    assert_eq!(
        load(dir.path()).unwrap(),
        ["com.example.bank", "ru.oneme.app"]
    );
    assert_eq!(
        tunnel_packages(dir.path(), &catalog()).unwrap(),
        load(dir.path()).unwrap()
    );
    let view = entries(dir.path(), &catalog()).unwrap();
    assert_eq!(
        view.as_array()
            .unwrap()
            .iter()
            .filter(|app| app["selected"] == true)
            .count(),
        2
    );
    save(dir.path(), &catalog(), "[]").unwrap();
    assert!(load(dir.path()).unwrap().is_empty());
}

#[test]
fn invalid_names_do_not_replace_the_previous_selection() {
    let dir = tempdir().unwrap();
    save(dir.path(), &catalog(), r#"["com.example.bank"]"#).unwrap();
    for name in [
        "",
        "bank",
        "com..bank",
        ".com.bank",
        "com.bank.",
        "com.1bank",
        "com.bank-name",
        "com.bank\nroute :: 0",
        "соm.bank",
        " com.bank",
        "com.bank/other",
    ] {
        assert!(
            save(dir.path(), &catalog(), &json!([name]).to_string()).is_err(),
            "{name}"
        );
        assert_eq!(load(dir.path()).unwrap(), ["com.example.bank"]);
    }
}

#[test]
fn self_system_and_shared_uid_are_never_selectable() {
    let dir = tempdir().unwrap();
    for name in [
        "org.aegis.android",
        "android",
        "com.android.networkstack",
        "com.vendor.network",
        "com.vendor.core",
        "com.example.shared",
        "com.example.one",
        "com.example.two",
    ] {
        assert!(
            save(dir.path(), &catalog(), &json!([name]).to_string()).is_err(),
            "{name}"
        );
    }
    let view = entries(dir.path(), &catalog()).unwrap();
    assert_eq!(
        view.as_array()
            .unwrap()
            .iter()
            .filter(|app| app["eligible"] == true)
            .count(),
        2
    );
}

#[test]
fn unknown_app_cannot_be_added_and_uninstalled_app_is_not_applied() {
    let dir = tempdir().unwrap();
    assert!(save(dir.path(), &catalog(), r#"["com.example.absent"]"#).is_err());
    save(dir.path(), &catalog(), r#"["com.example.bank"]"#).unwrap();
    assert!(tunnel_packages(dir.path(), "[]").unwrap().is_empty());
    // The choice is kept if the same ordinary package is installed again.
    assert_eq!(
        tunnel_packages(dir.path(), &catalog()).unwrap(),
        ["com.example.bank"]
    );
}

#[test]
fn installed_app_that_becomes_system_or_shared_stops_spec_generation() {
    let dir = tempdir().unwrap();
    save(dir.path(), &catalog(), r#"["com.example.bank"]"#).unwrap();
    let mut apps: Value = serde_json::from_str(&catalog()).unwrap();
    apps[1]["system"] = json!(true);
    assert!(tunnel_packages(dir.path(), &apps.to_string()).is_err());
    apps[1]["system"] = json!(false);
    apps[1]["uid"] = json!(10100);
    assert!(tunnel_packages(dir.path(), &apps.to_string()).is_err());
}

#[test]
fn corrupt_settings_are_reported_and_can_be_explicitly_reset() {
    let dir = tempdir().unwrap();
    for text in [
        "broken",
        r#"["org.aegis.android"]"#,
        r#"["com..bad"]"#,
        "{}",
    ] {
        std::fs::write(dir.path().join("excluded-apps.json"), text).unwrap();
        assert!(load(dir.path()).is_err());
        assert!(tunnel_packages(dir.path(), &catalog()).is_err());
    }
    save(dir.path(), &catalog(), "[]").unwrap();
    assert!(load(dir.path()).unwrap().is_empty());
}

#[test]
fn malformed_or_oversized_input_is_refused() {
    let dir = tempdir().unwrap();
    for selection in ["null", "{}", "[1]", "[", &" ".repeat(65537)] {
        assert!(save(dir.path(), &catalog(), selection).is_err());
    }
    for inventory in [
        "null",
        "{}",
        "[{}]",
        r#"[{"package":"com.example.bank","uid":-1,"system":false}]"#,
    ] {
        assert!(entries(dir.path(), inventory).is_err());
    }
    let duplicate = r#"[{"package":"com.example.bank","uid":10101,"system":false},{"package":"com.example.bank","uid":10102,"system":false}]"#;
    assert!(entries(dir.path(), duplicate).is_err());
}

#[test]
fn persistence_errors_are_visible() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("missing");
    assert!(save(&missing, &catalog(), "[]").is_err());
    std::fs::create_dir(dir.path().join("excluded-apps.json")).unwrap();
    assert!(save(dir.path(), &catalog(), "[]").is_err());
}

#[test]
fn persisted_names_are_validated_without_an_installed_catalog() {
    let dir = tempdir().unwrap();
    for name in [
        "org.aegis.android",
        "android",
        "com.android.networkstack",
        "com..bank",
        "com.bank\nroute :: 0",
        "соm.bank",
        "com.bank/other",
        "com.1bank",
        "bank",
    ] {
        std::fs::write(
            dir.path().join("excluded-apps.json"),
            json!([name]).to_string(),
        )
        .unwrap();
        assert!(load(dir.path()).is_err(), "{name}");
    }
}

#[test]
fn normal_names_and_secondary_user_uids_are_supported() {
    let dir = tempdir().unwrap();
    let inventory = json!([
        {"package": "android", "uid": 1000, "system": true},
        {"package": "com.Example_bank.App2", "uid": 110101, "system": false},
        {"package": "com.vendor.phone", "uid": 101000, "system": false}
    ])
    .to_string();
    save(dir.path(), &inventory, r#"["com.Example_bank.App2"]"#).unwrap();
    assert_eq!(
        tunnel_packages(dir.path(), &inventory).unwrap(),
        ["com.Example_bank.App2"]
    );
    assert!(save(dir.path(), &inventory, r#"["com.vendor.phone"]"#).is_err());
}

#[test]
fn stored_settings_are_private_and_bounded() {
    let dir = tempdir().unwrap();
    let too_many = json!(vec!["com.example.bank"; 513]).to_string();
    assert!(save(dir.path(), &catalog(), &too_many).is_err());
    save(dir.path(), &catalog(), r#"["com.example.bank"]"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("excluded-apps.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    std::fs::write(dir.path().join("excluded-apps.json"), " ".repeat(65537)).unwrap();
    assert!(load(dir.path()).is_err());
}
