//! Which server systems the own-server install admits.

use super::*;

const ADMITTED: [(&str, &str); 5] = [
    ("ubuntu", "22.04"),
    ("ubuntu", "24.04"),
    ("ubuntu", "26.04"),
    ("debian", "12"),
    ("debian", "13"),
];

fn facts(os_id: &str, os_version: &str) -> Facts {
    serde_json::from_value(serde_json::json!({
        "arch": "x86_64", "existing": null, "free_bytes": 4u64 << 30,
        "iptables": false, "listening_tcp": [22], "listening_udp": [53],
        "nft": true, "openssl": true, "os_id": os_id, "os_version": os_version,
        "python3": true, "sudo": "root", "open_journal": false, "systemd": true, "uid": 0
    }))
    .unwrap()
}

fn plan(os_id: &str, os_version: &str, lang: Lang) -> Result<Plan, ProvisionError> {
    let want = Want {
        arch: "x86_64",
        relay_port: 443,
        enroll_port: 9445,
        auth: AuthKind::Key,
        has_password: false,
        required_free: required_free(1024),
        lang,
    };
    admit(&facts(os_id, os_version), want, ExistingIntent::Ask, |_| {
        Choice::Cancel
    })
}

#[test]
fn every_admitted_system_plans_an_install() {
    for (id, version) in ADMITTED {
        assert_eq!(
            plan(id, version, Lang::En).unwrap(),
            Plan::Install,
            "{id} {version}"
        );
    }
}

#[test]
fn every_other_system_is_refused_before_anything_else() {
    let refused = [
        // Interim and future Ubuntu, releases out of the list.
        ("ubuntu", "20.04"),
        ("ubuntu", "25.04"),
        ("ubuntu", "25.10"),
        ("ubuntu", "26.10"),
        ("ubuntu", "28.04"),
        // Point releases, spaces and other spellings are not the exact id.
        ("ubuntu", "26.04.1"),
        ("ubuntu", "26.4"),
        ("ubuntu", "26.04 "),
        ("ubuntu", "2604"),
        ("ubuntu", "13"),
        ("Ubuntu", "26.04"),
        ("debian", "11"),
        ("debian", "14"),
        ("debian", "13.2"),
        ("debian", "013"),
        ("debian", "trixie"),
        ("debian", "26.04"),
        ("Debian", "13"),
        // Debian testing and sid carry no VERSION_ID.
        ("debian", ""),
        ("ubuntu", ""),
        ("", ""),
        ("", "13"),
        // A derivative keeps its own ID whatever its ID_LIKE says.
        ("linuxmint", "22"),
        ("linuxmint", "26.04"),
        ("pop", "24.04"),
        ("kali", "13"),
        ("raspbian", "13"),
        ("ubuntu debian", "26.04"),
        ("ubuntu-core", "26.04"),
        ("almalinux", "9.8"),
        ("fedora", "40"),
    ];
    for (id, version) in refused {
        let error = plan(id, version, Lang::En).unwrap_err();
        assert_eq!(error.code, ErrorCode::OsUnsupported, "{id} {version}");
        assert_eq!(error.detail, format!("{id} {version}").trim());
    }
}

#[test]
fn the_refusal_names_every_admitted_system_in_each_language() {
    for lang in [Lang::En, Lang::Ru] {
        let text = plan("debian", "14", lang).unwrap_err().to_string();
        for (id, version) in ADMITTED {
            let name = match id {
                "ubuntu" => "Ubuntu",
                _ => "Debian",
            };
            assert!(text.contains(&format!("{name} {version}")), "{text}");
        }
    }
}
