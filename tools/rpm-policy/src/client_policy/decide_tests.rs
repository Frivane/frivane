use super::{decide, Action, Facts, Verdict, MODULE, PRIORITY};
use crate::carrier::Phase;
use crate::Error;

fn facts<'a>(action: Action, count: u32, phase: Phase, modules: &'a [(u32, &'a str)]) -> Facts<'a> {
    Facts {
        action,
        count,
        phase,
        same_package: true,
        enforcing: true,
        domain_running: false,
        cil_matches: true,
        modules,
    }
}

#[test]
fn install_loads_only_the_sealed_module() {
    let empty: &[(u32, &str)] = &[];
    let loaded = [(PRIORITY, MODULE)];
    let sealed = facts(Action::Install, 1, Phase::Sealed, empty);
    assert_eq!(decide(&sealed).unwrap(), Verdict::Install);
    let again = facts(Action::Install, 1, Phase::Sealed, &loaded);
    assert_eq!(decide(&again).unwrap(), Verdict::Keep);
    let mut upgrade = facts(Action::Install, 2, Phase::Sealed, &loaded);
    assert_eq!(decide(&upgrade).unwrap(), Verdict::Install);
    upgrade.domain_running = true;
    assert_eq!(decide(&upgrade).unwrap(), Verdict::Keep);
    let open = facts(Action::Install, 1, Phase::Pre, empty);
    assert_eq!(decide(&open).unwrap_err(), Error::Ownership);
}

#[test]
fn erase_removes_only_after_the_domain_stops() {
    let loaded = [(PRIORITY, MODULE)];
    let erasing = facts(Action::Remove, 0, Phase::Erasing, &loaded);
    assert_eq!(decide(&erasing).unwrap(), Verdict::Remove);
    let mut running = erasing;
    running.domain_running = true;
    assert_eq!(decide(&running).unwrap_err(), Error::Selinux);
    let gone = facts(Action::Remove, 0, Phase::Erased, &[]);
    assert_eq!(decide(&gone).unwrap(), Verdict::Absent);
    let upgrade = facts(Action::Remove, 1, Phase::Sealed, &loaded);
    assert_eq!(decide(&upgrade).unwrap(), Verdict::Keep);
    for phase in [Phase::Sealed, Phase::Pre] {
        let mut old = facts(Action::Remove, 1, phase, &loaded);
        old.same_package = false;
        old.domain_running = true;
        assert_eq!(decide(&old).unwrap(), Verdict::Keep);
        old.count = 0;
        assert_eq!(decide(&old).unwrap_err(), Error::Ownership);
    }
}

#[test]
fn foreign_priority_permissive_and_digest_are_refusals() {
    let foreign = [(100u32, MODULE)];
    let installed = facts(Action::Install, 1, Phase::Sealed, &foreign);
    assert_eq!(decide(&installed).unwrap_err(), Error::Ownership);
    let mut permissive = facts(Action::Install, 1, Phase::Sealed, &[]);
    permissive.enforcing = false;
    assert_eq!(decide(&permissive).unwrap_err(), Error::Selinux);
    let mut digest = facts(Action::Install, 1, Phase::Sealed, &[]);
    digest.cil_matches = false;
    assert_eq!(decide(&digest).unwrap_err(), Error::Digest);
    let mut other = facts(Action::Install, 1, Phase::Sealed, &[]);
    other.same_package = false;
    assert_eq!(decide(&other).unwrap_err(), Error::Ownership);
}

#[test]
fn a_running_domain_blocks_a_first_install() {
    let mut facts = facts(Action::Install, 1, Phase::Sealed, &[]);
    facts.domain_running = true;
    assert_eq!(decide(&facts).unwrap_err(), Error::Selinux);
}
