//! Pure install payload planning; no filesystem, service, driver or native calls.
use std::collections::BTreeMap;

pub(crate) mod driver_package;

pub(crate) const LEGACY_PROJECT_LICENSE_NAMES: &[&str] =
    &["LICENSE-APACHE", "LICENSE-MIT", "NOTICE"];
pub(crate) const PROJECT_LICENSE_NAMES: &[&str] = &[
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "NOTICE",
    "THIRD-PARTY-NOTICES",
];
/// Kits built with the GNU toolchain (schemas 21 and 22) add the notices of
/// the runtime linked into their executables. Sorted, as receipts list them.
pub(crate) const GNU_PROJECT_LICENSE_NAMES: &[&str] = &[
    "GNU-RUNTIME-NOTICES.txt",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "NOTICE",
    "THIRD-PARTY-NOTICES",
];
/// The Wintun kit adds the Wintun license exactly as published with the DLL.
pub(crate) const WINTUN_PROJECT_LICENSE_NAMES: &[&str] = &[
    "GNU-RUNTIME-NOTICES.txt",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "NOTICE",
    "THIRD-PARTY-NOTICES",
    "WINTUN-LICENSE.txt",
];
const CLIENT_BINARIES: &[&str] = &["aegis-client.exe", "aegis-winctl.exe"];
const TUNNEL_BINARIES: &[&str] = CLIENT_BINARIES;

pub(crate) struct InstallPayloadPlan {
    pub(crate) binary_names: &'static [&'static str],
    pub(crate) license_names: &'static [&'static str],
}

pub(crate) fn plan<T>(
    system_tunnel: bool,
    project_licenses: bool,
    verified_files: &BTreeMap<String, T>,
) -> Result<InstallPayloadPlan, &'static str> {
    let binary_names = if verified_files.contains_key("wintun.dll") {
        super::package::desktop::WINTUN_INSTALLED_NAMES
    } else if verified_files.contains_key("aegis-tray.exe") {
        super::package::desktop::INSTALLED_NAMES
    } else if system_tunnel {
        TUNNEL_BINARIES
    } else {
        CLIENT_BINARIES
    };
    if binary_names
        .iter()
        .any(|name| !verified_files.contains_key(*name))
    {
        return Err("installed binary payload is incomplete");
    }
    let count = PROJECT_LICENSE_NAMES
        .iter()
        .filter(|name| verified_files.contains_key(**name))
        .count();
    let gnu = verified_files.contains_key("GNU-RUNTIME-NOTICES.txt");
    let wintun = verified_files.contains_key("WINTUN-LICENSE.txt");
    // The Wintun license never travels without its DLL, nor the DLL without
    // it; both come only in a GNU-built kit.
    if wintun != verified_files.contains_key("wintun.dll") || (wintun && !gnu) {
        return Err("installed Wintun payload and its license disagree");
    }
    let license_names = match (project_licenses, count, gnu, wintun) {
        (true, 4, true, true) => WINTUN_PROJECT_LICENSE_NAMES,
        (true, 4, true, false) => GNU_PROJECT_LICENSE_NAMES,
        (false, 0, false, false) => &[][..],
        (true, 4, false, false) => PROJECT_LICENSE_NAMES,
        (true, 3, false, false) if !verified_files.contains_key("THIRD-PARTY-NOTICES") => {
            LEGACY_PROJECT_LICENSE_NAMES
        }
        _ => return Err("installed project-license declaration and payload disagree"),
    };
    Ok(InstallPayloadPlan {
        binary_names,
        license_names,
    })
}

pub(crate) fn validate_license_receipt(
    files: &BTreeMap<String, String>,
) -> Result<(), &'static str> {
    if files.is_empty() {
        return Ok(());
    }
    let names = files.keys().map(String::as_str).collect::<Vec<_>>();
    if ![
        PROJECT_LICENSE_NAMES,
        LEGACY_PROJECT_LICENSE_NAMES,
        GNU_PROJECT_LICENSE_NAMES,
        WINTUN_PROJECT_LICENSE_NAMES,
    ]
    .contains(&names.as_slice())
    {
        return Err("installed project-license receipt leaf set rejected");
    }
    if files.values().any(|hash| {
        hash.len() != 64
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        return Err("installed project-license receipt digest rejected");
    }
    Ok(())
}

pub(crate) fn license_size_limit(name: &str) -> usize {
    if name == "THIRD-PARTY-NOTICES" {
        8 * 1024 * 1024
    } else {
        65536
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binaries() -> BTreeMap<String, ()> {
        TUNNEL_BINARIES
            .iter()
            .map(|name| (name.to_string(), ()))
            .collect()
    }
    #[test]
    fn notice_payload_and_legacy_license_plan_have_separate_exact_sets() {
        let mut files = binaries();
        for name in LEGACY_PROJECT_LICENSE_NAMES {
            files.insert(name.to_string(), ());
        }
        assert_eq!(
            plan(false, true, &files).unwrap().license_names,
            LEGACY_PROJECT_LICENSE_NAMES
        );
        files.insert("THIRD-PARTY-NOTICES".into(), ());
        assert_eq!(
            plan(false, true, &files).unwrap().license_names,
            PROJECT_LICENSE_NAMES
        );
        assert_eq!(license_size_limit("NOTICE"), 65536);
        assert_eq!(license_size_limit("THIRD-PARTY-NOTICES"), 8 * 1024 * 1024);
        assert!(
            include_bytes!("../../../../THIRD-PARTY-NOTICES").len()
                <= license_size_limit("THIRD-PARTY-NOTICES")
        );
    }
    #[test]
    fn legacy_and_licensed_plans_preserve_executable_members() {
        let mut files = binaries();
        for system_tunnel in [false, true] {
            let expected = if system_tunnel {
                TUNNEL_BINARIES
            } else {
                CLIENT_BINARIES
            };
            let legacy = plan(system_tunnel, false, &files).unwrap();
            assert_eq!(legacy.binary_names, expected);
            assert!(legacy.license_names.is_empty());
        }
        assert!(
            plan(false, true, &files).is_err(),
            "true flag requires all three licenses"
        );
        for name in PROJECT_LICENSE_NAMES {
            files.insert(name.to_string(), ());
        }
        assert!(
            plan(false, false, &files).is_err(),
            "legacy false flag refuses license extras"
        );
        for system_tunnel in [false, true] {
            let licensed = plan(system_tunnel, true, &files).unwrap();
            assert_eq!(
                licensed.binary_names,
                if system_tunnel {
                    TUNNEL_BINARIES
                } else {
                    CLIENT_BINARIES
                }
            );
            assert_eq!(licensed.license_names, PROJECT_LICENSE_NAMES);
            assert!(licensed
                .binary_names
                .iter()
                .all(|name| !PROJECT_LICENSE_NAMES.contains(name)));
        }
    }
    #[test]
    fn gnu_and_wintun_kits_install_their_notices_and_only_with_their_payload() {
        let mut files = binaries();
        for name in PROJECT_LICENSE_NAMES {
            files.insert(name.to_string(), ());
        }
        files.insert("GNU-RUNTIME-NOTICES.txt".into(), ());
        assert_eq!(
            plan(true, true, &files).unwrap().license_names,
            GNU_PROJECT_LICENSE_NAMES
        );
        // Runtime notices with no project licenses declared are refused.
        assert!(plan(true, false, &files).is_err());
        let mut wintun = files.clone();
        wintun.insert("WINTUN-LICENSE.txt".into(), ());
        // The license alone, without the DLL, is refused, and the reverse.
        assert!(plan(true, true, &wintun).is_err());
        wintun.insert("wintun.dll".into(), ());
        for name in super::super::package::desktop::INSTALLED_NAMES {
            wintun.insert(name.to_string(), ());
        }
        let planned = plan(true, true, &wintun).unwrap();
        assert_eq!(planned.license_names, WINTUN_PROJECT_LICENSE_NAMES);
        assert_eq!(
            planned.binary_names,
            super::super::package::desktop::WINTUN_INSTALLED_NAMES
        );
        wintun.remove("WINTUN-LICENSE.txt");
        assert!(plan(true, true, &wintun).is_err());
        // Wintun never comes without the GNU runtime notices.
        let mut no_runtime = wintun.clone();
        no_runtime.insert("WINTUN-LICENSE.txt".into(), ());
        no_runtime.remove("GNU-RUNTIME-NOTICES.txt");
        assert!(plan(true, true, &no_runtime).is_err());
        for set in [GNU_PROJECT_LICENSE_NAMES, WINTUN_PROJECT_LICENSE_NAMES] {
            let receipt: BTreeMap<_, _> = set
                .iter()
                .map(|n| (n.to_string(), "a".repeat(64)))
                .collect();
            assert!(validate_license_receipt(&receipt).is_ok());
            let mut sorted = set.to_vec();
            sorted.sort_unstable();
            assert_eq!(sorted, set);
        }
    }
    #[test]
    fn every_partial_license_set_and_missing_executable_refuses() {
        for mask in 1u8..16 {
            let mut files = binaries();
            for (index, name) in PROJECT_LICENSE_NAMES.iter().enumerate() {
                if mask & (1 << index) != 0 {
                    files.insert(name.to_string(), ());
                }
            }
            assert!(plan(false, false, &files).is_err());
            if mask == 7 || mask == 15 {
                assert!(plan(false, true, &files).is_ok());
                assert!(plan(true, true, &files).is_ok());
            } else {
                assert!(plan(false, true, &files).is_err());
                assert!(plan(true, true, &files).is_err());
            }
        }
        let mut files = binaries();
        files.remove("aegis-client.exe");
        assert!(plan(false, false, &files).is_err());
        assert!(plan(true, false, &files).is_err());
    }
    #[test]
    fn license_receipt_refuses_partial_extra_traversal_and_bad_digests() {
        let complete: BTreeMap<_, _> = PROJECT_LICENSE_NAMES
            .iter()
            .map(|name| (name.to_string(), "a".repeat(64)))
            .collect();
        assert!(validate_license_receipt(&BTreeMap::new()).is_ok());
        assert!(validate_license_receipt(&complete).is_ok());
        for name in PROJECT_LICENSE_NAMES {
            let mut missing = complete.clone();
            missing.remove(*name);
            if *name == "THIRD-PARTY-NOTICES" {
                assert!(
                    validate_license_receipt(&missing).is_ok(),
                    "legacy receipt still has its three exact leaves"
                );
            } else {
                assert!(validate_license_receipt(&missing).is_err());
            }
        }
        for name in ["extra.txt", "../NOTICE", "aegis-client.exe"] {
            let mut extra = complete.clone();
            extra.insert(name.into(), "a".repeat(64));
            assert!(validate_license_receipt(&extra).is_err());
        }
        for hash in [
            "A".repeat(64),
            "g".repeat(64),
            "a".repeat(63),
            "a".repeat(65),
            String::new(),
        ] {
            let mut bad = complete.clone();
            bad.insert("NOTICE".into(), hash);
            assert!(validate_license_receipt(&bad).is_err());
        }
    }
}
