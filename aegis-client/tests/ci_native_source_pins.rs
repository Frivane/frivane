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

// The two workflow pins for the native ARM64 Poisson and device-guard jobs
// live only in the private CI, which runs those jobs. The public workflow has
// no native jobs, so they are not part of this tree.
