//! Independent unit-name inventories and per-phase authenticated timer binding.
use super::*;
use std::collections::BTreeSet;

const TIMER: &str = "etc/systemd/system/aegis-auto-gateway-identity.timer";
const STAGING: &str = include_str!("../../../../../scripts/build-package-root.sh");
const COORDINATOR_SOURCE: &str =
    include_str!("../../../../../scripts/lib/aegis_installer_auto_v2.py");

fn quoted_names(source: &str, declaration: &str) -> BTreeSet<String> {
    let body = source
        .split_once(declaration)
        .unwrap()
        .1
        .split_once("\n)")
        .unwrap()
        .0;
    let mut names = BTreeSet::new();
    for token in body
        .split(['\n', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let name: String = serde_json::from_str(token).unwrap();
        assert!(names.insert(name), "duplicate unit name in {declaration}");
    }
    assert!(!names.is_empty());
    names
}

fn protected_unit_names(paths: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    paths
        .into_iter()
        .filter_map(|path| path.strip_prefix("etc/systemd/system/").map(str::to_owned))
        .collect()
}

#[test]
fn protected_unit_names_equal_independent_staging_and_coordinator_sets() {
    let staged = quoted_names(STAGING, "\nAUTO_SYSTEMD_UNITS=(\n");
    let coordinator = quoted_names(COORDINATOR_SOURCE, "\nFRESH_CLIENT_UNITS = (\n");
    let split = protected_unit_names(client_removal_paths().unwrap());
    assert!(staged.contains("aegis-auto-gateway-identity.timer"));
    assert_eq!(
        split, staged,
        "staged unit missing from protected removal roster"
    );
    assert_eq!(
        split, coordinator,
        "coordinator must authenticate every protected unit"
    );
    let (root, roster) = fixture();
    let expected: BTreeSet<_> = client_removal_paths().unwrap().into_iter().collect();
    for phase in ["prerm", "postrm"] {
        let checked =
            check_client_removal_handoff(&hook(&roster, phase), phase, root.path(), VERSION)
                .unwrap();
        let names: BTreeSet<_> = checked["files"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            names, expected,
            "incomplete authenticated payload in {phase}"
        );
        assert_eq!(
            protected_unit_names(names),
            staged,
            "unit-name drift in {phase}"
        );
    }
}

#[test]
fn identity_timer_hash_and_both_modes_are_authenticated_in_each_phase() {
    let (root, roster) = fixture();
    let expected_sha = sha256_of(&root.path().join(TIMER)).unwrap();
    for phase in ["prerm", "postrm"] {
        let checked =
            check_client_removal_handoff(&hook(&roster, phase), phase, root.path(), VERSION)
                .unwrap();
        assert_eq!(
            checked["files"][TIMER],
            json!({
                "sha256": expected_sha, "mode": 0o644, "retained_mode": 0o444,
            })
        );
        for (field, value) in [
            ("sha256", json!("0".repeat(64))),
            ("mode", json!(0o600)),
            ("retained_mode", json!(0o555)),
        ] {
            let mut changed = roster.clone();
            changed["files"][TIMER][field] = value;
            assert!(
                check_client_removal_handoff(&hook(&changed, phase), phase, root.path(), VERSION,)
                    .is_err(),
                "accepted changed timer {field} in {phase}"
            );
        }
    }
    fs::write(root.path().join(TIMER), b"changed packaged timer\n").unwrap();
    for phase in ["prerm", "postrm"] {
        assert!(
            check_client_removal_handoff(&hook(&roster, phase), phase, root.path(), VERSION,)
                .is_err(),
            "accepted changed timer bytes in {phase}"
        );
    }
}

#[test]
fn either_phase_refuses_missing_or_same_count_substituted_identity_timer() {
    let (root, roster) = fixture();
    for phase in ["prerm", "postrm"] {
        let mut missing = roster.clone();
        let entry = missing["files"]
            .as_object_mut()
            .unwrap()
            .remove(TIMER)
            .unwrap();
        assert!(
            check_client_removal_handoff(&hook(&missing, phase), phase, root.path(), VERSION,)
                .is_err(),
            "accepted omitted timer in {phase}"
        );
        missing["files"]["etc/systemd/system/aegis-unreviewed.timer"] = entry;
        assert_eq!(
            missing["files"].as_object().unwrap().len(),
            roster["files"].as_object().unwrap().len()
        );
        assert!(
            check_client_removal_handoff(&hook(&missing, phase), phase, root.path(), VERSION,)
                .is_err(),
            "accepted equal-count timer substitution in {phase}"
        );
    }
}
