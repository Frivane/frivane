use super::*;

const PRIMARY: &str = "/n1.v1.Stream/Open";
const OLD: &str = "/n0.v1.Stream/Open";
const START: u64 = 1000;

#[test]
fn ownserver_rotation_grace_exact_primary_and_one_alias_with_default_fourteen_days() {
    let mut grace = RouteGrace::activate(PRIMARY, OLD, START, None, u64::MAX).unwrap();
    assert_eq!(grace.admit(PRIMARY, START, Some(0)), Admission::Primary);
    assert_eq!(
        grace.admit(OLD, START, Some(0)),
        Admission::Alias {
            remaining_secs: 14 * DAY
        }
    );
    assert_eq!(
        grace.admit("/other.v1.Stream/Open", START, Some(0)),
        Admission::Rejected
    );
    assert_eq!(
        grace.admit(OLD, START + 14 * DAY - 1, Some(14 * DAY - 1)),
        Admission::Alias { remaining_secs: 1 }
    );
    assert_eq!(
        grace.admit(OLD, START + 14 * DAY, Some(14 * DAY)),
        Admission::Rejected
    );
    assert_eq!(
        grace.admit(PRIMARY, START + 14 * DAY, Some(14 * DAY)),
        Admission::Primary
    );
}

#[test]
fn ownserver_rotation_grace_maximum_and_old_credential_expiry_never_extend() {
    assert!(RouteGrace::activate(PRIMARY, OLD, START, Some(0), u64::MAX).is_err());
    assert!(RouteGrace::activate(PRIMARY, OLD, START, Some(31), u64::MAX).is_err());
    assert!(RouteGrace::activate(PRIMARY, PRIMARY, START, None, u64::MAX).is_err());
    assert!(RouteGrace::activate(PRIMARY, OLD, START, None, START).is_err());
    assert!(RouteGrace::activate(PRIMARY, OLD, u64::MAX - 1, None, u64::MAX).is_err());
    let mut cap = RouteGrace::activate(PRIMARY, OLD, START, Some(30), u64::MAX).unwrap();
    assert_eq!(
        cap.admit(OLD, START + 30 * DAY, Some(30 * DAY)),
        Admission::Rejected
    );
    let mut credentials = RouteGrace::activate(PRIMARY, OLD, START, None, START + 2 * DAY).unwrap();
    assert_eq!(
        credentials.admit(OLD, START, Some(0)),
        Admission::Alias {
            remaining_secs: 2 * DAY
        }
    );
    assert_eq!(
        credentials.admit(OLD, START + 2 * DAY, Some(2 * DAY)),
        Admission::Rejected
    );
}

#[test]
fn ownserver_rotation_grace_rollback_or_unproven_restart_closes_alias_irreversibly() {
    for kind in 0..3 {
        let mut grace = RouteGrace::activate(PRIMARY, OLD, START, None, u64::MAX).unwrap();
        assert!(matches!(
            grace.admit(OLD, START + 100, Some(100)),
            Admission::Alias { .. }
        ));
        let (now, elapsed) = match kind {
            0 => (START + 99, Some(101)),
            1 => (START + 101, Some(99)),
            _ => (START + 101, None),
        };
        assert_eq!(grace.admit(OLD, now, elapsed), Admission::Rejected);
        assert_eq!(
            grace.admit(OLD, START + 102, Some(102)),
            Admission::Rejected
        );
        assert_eq!(
            grace.admit(PRIMARY, START + 102, Some(102)),
            Admission::Primary
        );
    }
}

#[test]
fn ownserver_rotation_grace_frozen_wall_clock_cannot_outlive_monotonic_budget() {
    let mut grace = RouteGrace::activate(PRIMARY, OLD, START, None, u64::MAX).unwrap();
    assert_eq!(
        grace.admit(OLD, START, Some(14 * DAY - 1)),
        Admission::Alias { remaining_secs: 1 }
    );
    assert_eq!(grace.admit(OLD, START, Some(14 * DAY)), Admission::Rejected);
    let mut credentials = RouteGrace::activate(PRIMARY, OLD, START, None, START + 2 * DAY).unwrap();
    assert_eq!(
        credentials.admit(OLD, START, Some(2 * DAY)),
        Admission::Rejected
    );
}

#[test]
fn ownserver_rotation_grace_rejects_noncanonical_path_forms_without_normalizing_old_bytes() {
    for path in [
        "", "plain", "/", "/a/", "/a//b", "/../b", "/a?b", "/a#b", "/a%2fb", "/a b", "/а/b",
    ] {
        assert!(RouteGrace::activate(PRIMARY, path, START, None, u64::MAX).is_err());
        assert!(RouteGrace::activate(path, OLD, START, None, u64::MAX).is_err());
    }
}
