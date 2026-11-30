//! Source-only admission regression: no privilege, namespaces, or network.
mod common;

use sha2::{Digest, Sha256};

const DRIVER: &str = include_str!("../../scripts/test-device-egress-guard-native.py");

fn assignment<'a>(source: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name} = '");
    source
        .lines()
        .find_map(|line| line.strip_prefix(&prefix)?.strip_suffix('\''))
        .expect("one literal reviewed source pin")
}

#[test]
fn native_guard_reviewed_sources_match_exact_bytes() {
    // R12 helper review: docs/operations/guard-repin-r12-review.md.
    // The driver is the single literal pin list; an unchanged contract keeps
    // its previous reviewed identity rather than receiving an artificial repin.
    for (name, bytes) in [
        (
            "SETTLE_SHA",
            include_bytes!("../../scripts/lib/aegis-device-guard-ruleset-settle.sh").as_slice(),
        ),
        (
            "HELPER_SHA",
            include_bytes!("../../scripts/aegis-device-egress-guard.sh").as_slice(),
        ),
        (
            "CONTRACT_SHA",
            include_bytes!("../../scripts/test-device-egress-guard-contract.sh").as_slice(),
        ),
        (
            "STAGE_SHA",
            include_bytes!("../../scripts/deviceguard-native-private-stage.py").as_slice(),
        ),
    ] {
        assert_eq!(
            format!("{:x}", Sha256::digest(bytes)),
            assignment(DRIVER, name),
            "{name}: explicit source review and repin required"
        );
    }
}

#[test]
fn ci_exact_poisson_positive_uses_its_live_integration_target() {
    let workflow = include_str!("../../.github/workflows/ci.yml");
    for name in [
        "Native ARM64 exact Poisson TLS/UDP positive",
        "Native ARM64 remaining client, server, Brain and Geneva tests",
        "Exact core Poisson positives with Mach diagnostic",
    ] {
        let marker = format!("      - name: {name}\n");
        let step = workflow
            .split_once(&marker)
            .expect("required Poisson CI step")
            .1
            .split("      - name:")
            .next()
            .unwrap();
        assert!(step.contains("--test poisson_control_live"), "{name}");
        assert!(step.contains("--exact --list"), "{name}");
        assert!(step.contains("grep -Fxc"), "{name}");
        assert!(step.contains("== 1 ]]"), "{name}");
    }
}

#[test]
fn native_guard_driver_is_pinned_in_workflow_and_inert_test() {
    let pin = format!("{:x}", Sha256::digest(DRIVER.as_bytes()));
    let workflow = include_str!("../../.github/workflows/ci.yml");
    assert!(
        workflow.contains(&format!("--reviewed-driver-sha {pin} ")),
        "workflow requires reviewed driver SHA {pin}"
    );
    let inert = include_str!("../../scripts/test-deviceguard-ci-privilege-inert.py");
    assert!(inert.contains(&format!("PIN = \"{pin}\"")));
}
