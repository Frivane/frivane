//! Pure install payload planning; no filesystem, service, driver or native calls.
use std::collections::BTreeMap;

pub(crate) const LEGACY_PROJECT_LICENSE_NAMES: &[&str] =
    &["LICENSE-APACHE", "LICENSE-MIT", "NOTICE"];
pub(crate) const PROJECT_LICENSE_NAMES: &[&str] = &[
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "NOTICE",
    "THIRD-PARTY-NOTICES",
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
    let binary_names = if system_tunnel {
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
    let license_names = match (project_licenses, count) {
        (false, 0) => &[][..],
        (true, 4) => PROJECT_LICENSE_NAMES,
        (true, 3) if !verified_files.contains_key("THIRD-PARTY-NOTICES") => {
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
    if names != PROJECT_LICENSE_NAMES && names != LEGACY_PROJECT_LICENSE_NAMES {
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
