use super::{
    evr,
    machine::{transition, Intent, LeaseAt, Outcome, PackageId, Phase, Record, Request, Step},
    parse, HELPER,
};
use crate::Error;
use std::cmp::Ordering;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn package(version: &str, release: &str, epoch: u32) -> PackageId {
    PackageId::new("aegis-client", epoch, version, release, "x86_64").unwrap()
}

fn request<'a>(step: Step, count: u32, package: &'a PackageId, deny: Option<u64>) -> Request<'a> {
    Request {
        step,
        count,
        package,
        prior_deny: deny,
        helper_sha256: SHA,
        lock_held: true,
    }
}

fn stored(outcome: Outcome) -> Record {
    match outcome {
        Outcome::Store(record) | Outcome::Keep(record) => record,
    }
}

fn install(version: &str) -> Record {
    let package = package(version, "1.el9", 0);
    stored(transition(None, &request(Step::Post, 1, &package, None)).unwrap())
}

#[test]
fn rpm_order_is_not_lexical() {
    let pairs = [
        ("1.0", "1.0", Ordering::Equal),
        ("1.0", "2.0", Ordering::Less),
        ("2.0", "2.0.1", Ordering::Less),
        ("2.0.1", "2.0.1a", Ordering::Less),
        ("1a", "1.1", Ordering::Less),
        ("1.0", "1.0~rc1", Ordering::Greater),
        ("1.0^20201111", "1.0", Ordering::Greater),
        ("1.0^20201111", "1.0.1", Ordering::Less),
        ("01", "1", Ordering::Equal),
        ("10", "9", Ordering::Greater),
        ("0.3.9", "0.3.10", Ordering::Less),
        ("1.el9", "2.el9", Ordering::Less),
        ("1.el9", "1.el10", Ordering::Less),
        ("1.el9", "1.el9_8", Ordering::Less),
    ];
    for (left, right, order) in pairs {
        assert_eq!(evr::segment(left, right), order, "{left} ? {right}");
    }
    assert_eq!(evr::cmp(1, "0", "1", 0, "9", "1"), Ordering::Greater);
}

#[test]
fn argv_is_fixed_and_cannot_name_another_helper() {
    let good = argv("post", "1", "0.3.50", "none");
    let mut extra = good.clone();
    extra.push("more".into());
    assert!(parse(&extra).is_err());
    let parsed = parse(&good).unwrap();
    assert_eq!(parsed.step, Step::Post);
    assert_eq!(parsed.count, 1);
    assert_eq!(parsed.prior_deny, None);
    assert_eq!(parsed.helper, HELPER);
    assert!(
        parse(&argv("preun", "0", "0.3.50", "4"))
            .unwrap()
            .prior_deny
            == Some(4)
    );
    for mut bad in [
        argv("post", "4", "0.3.50", "none"),
        argv("post", "1", "0.3.50", "0"),
        argv("post", "1", "0.3.50", "01"),
        argv("post", "01", "0.3.50", "none"),
        argv("side", "1", "0.3.50", "none"),
    ] {
        assert!(parse(&bad).is_err());
        bad.push("extra".into());
        assert!(parse(&bad).is_err());
    }
    let mut other = argv("post", "1", "0.3.50", "none");
    other[16] = "/tmp/alma-carrier".into();
    assert_eq!(parse(&other).unwrap_err(), Error::Format);
    assert!(PackageId::new("aegis-server", 0, "1", "1", "x86_64").is_err());
    assert!(PackageId::new("aegis-client", 0, "1", "1", "aarch64").is_err());
}

#[test]
fn first_post_seals_without_enabling_a_service() {
    let record = install("0.3.50");
    assert_eq!(record.phase, Phase::Sealed);
    assert_eq!(record.intent, Intent::Install);
    assert_eq!(record.lease_at, LeaseAt::Post);
    assert!(!record.services_enabled);
    assert_eq!(record.deny_generation, None);
    assert_eq!(record.generation, 1);
    let package = package("0.3.50", "1.el9", 0);
    let again = transition(Some(&record), &request(Step::Post, 1, &package, None)).unwrap();
    match again {
        Outcome::Keep(kept) => assert_eq!(kept.generation, 1),
        Outcome::Store(_) => panic!("retry wrote a new generation"),
    }
}

#[test]
fn pre_then_post_records_the_lease_before_the_files() {
    let package = package("0.3.50", "1.el9", 0);
    let opened = stored(transition(None, &request(Step::Pre, 1, &package, None)).unwrap());
    assert_eq!(opened.phase, Phase::Pre);
    assert_eq!(opened.lease_at, LeaseAt::Pre);
    let sealed =
        stored(transition(Some(&opened), &request(Step::Post, 1, &package, None)).unwrap());
    assert_eq!(sealed.phase, Phase::Sealed);
    assert_eq!(sealed.lease_at, LeaseAt::Pre);
    assert!(!sealed.services_enabled);
    assert_eq!(sealed.generation, 2);
}

#[test]
fn upgrade_downgrade_and_reinstall_keep_a_stored_deny() {
    let mut current = install("0.3.9");
    current.deny_generation = Some(4);
    current.check().unwrap();
    let newer = package("0.3.10", "1.el9", 0);
    assert_eq!(
        transition(Some(&current), &request(Step::Pre, 2, &newer, Some(9))).unwrap_err(),
        Error::Ownership
    );
    let opened = stored(transition(Some(&current), &request(Step::Pre, 2, &newer, None)).unwrap());
    assert_eq!(opened.intent, Intent::Upgrade);
    assert_eq!(opened.deny_generation, Some(4));
    let sealed =
        stored(transition(Some(&opened), &request(Step::Post, 2, &newer, Some(4))).unwrap());
    assert_eq!(sealed.phase, Phase::Sealed);
    assert_eq!(sealed.deny_generation, Some(4));
    assert!(!sealed.services_enabled);

    let same = package("0.3.10", "1.el9", 0);
    let again = stored(transition(Some(&sealed), &request(Step::Pre, 2, &same, None)).unwrap());
    assert_eq!(again.intent, Intent::Reinstall);
    assert_eq!(again.deny_generation, Some(4));

    let older = package("0.3.9", "1.el9", 0);
    let down = stored(transition(Some(&sealed), &request(Step::Pre, 2, &older, None)).unwrap());
    assert_eq!(down.intent, Intent::Downgrade);
    assert_eq!(down.deny_generation, Some(4));

    let epoch = package("0", "1.el9", 1);
    let jumped = stored(transition(Some(&sealed), &request(Step::Pre, 2, &epoch, None)).unwrap());
    assert_eq!(jumped.intent, Intent::Upgrade);
}

#[test]
fn erase_does_not_clear_the_deny_and_a_later_install_carries_it() {
    let mut current = install("0.3.50");
    current.deny_generation = Some(4);
    let installed = package("0.3.50", "1.el9", 0);
    let erasing =
        stored(transition(Some(&current), &request(Step::Preun, 0, &installed, None)).unwrap());
    assert_eq!(erasing.phase, Phase::Erasing);
    assert_eq!(erasing.intent, Intent::Erase);
    assert_eq!(erasing.deny_generation, Some(4));
    assert!(!erasing.services_enabled);
    let erased =
        stored(transition(Some(&erasing), &request(Step::Postun, 0, &installed, None)).unwrap());
    assert_eq!(erased.phase, Phase::Erased);
    assert_eq!(erased.deny_generation, Some(4));
    let other = package("0.3.51", "1.el9", 0);
    assert!(transition(Some(&erasing), &request(Step::Preun, 0, &other, None)).is_err());
    let installed =
        stored(transition(Some(&erased), &request(Step::Post, 1, &other, None)).unwrap());
    assert_eq!(installed.intent, Intent::Install);
    assert_eq!(installed.phase, Phase::Sealed);
    assert_eq!(installed.deny_generation, Some(4));
    assert_eq!(installed.lease_at, LeaseAt::Post);
}

#[test]
fn an_open_upgrade_yields_without_erasing_and_a_missing_lock_refuses() {
    let current = install("0.3.50");
    let newer = package("0.3.51", "1.el9", 0);
    let opened = stored(transition(Some(&current), &request(Step::Pre, 2, &newer, None)).unwrap());
    let sealed = stored(transition(Some(&opened), &request(Step::Post, 2, &newer, None)).unwrap());
    let old = package("0.3.50", "1.el9", 0);
    match transition(Some(&sealed), &request(Step::Preun, 1, &old, None)).unwrap() {
        Outcome::Keep(kept) => {
            assert_eq!(kept.phase, Phase::Sealed);
            assert_eq!(kept.version, "0.3.51");
        }
        Outcome::Store(_) => panic!("old package yield changed the ledger"),
    }
    match transition(Some(&sealed), &request(Step::Postun, 1, &old, None)).unwrap() {
        Outcome::Keep(_) => {}
        Outcome::Store(_) => panic!("old package cleanup changed the ledger"),
    }
    let mut unlocked = request(Step::Post, 1, &newer, None);
    unlocked.lock_held = false;
    assert_eq!(transition(None, &unlocked).unwrap_err(), Error::Lock);
    current.check().unwrap();
    let mut enabled = current.clone();
    enabled.services_enabled = true;
    assert_eq!(
        transition(
            Some(&enabled),
            &request(Step::Preun, 0, &package("0.3.50", "1.el9", 0), None)
        )
        .unwrap_err(),
        Error::Ownership
    );
}

#[test]
fn erase_abandons_an_open_pre_and_a_finished_erase_stays_put() {
    let mut installed = install("0.3.50");
    installed.deny_generation = Some(4);
    let older = package("0.3.50", "1.el9", 0);
    let newer = package("0.3.51", "1.el9", 0);
    let opened =
        stored(transition(Some(&installed), &request(Step::Pre, 2, &newer, None)).unwrap());
    assert_eq!(opened.phase, Phase::Pre);
    assert_eq!(
        transition(Some(&installed), &request(Step::Preun, 0, &newer, None)).unwrap_err(),
        Error::Ownership
    );
    let erasing =
        stored(transition(Some(&opened), &request(Step::Preun, 0, &older, None)).unwrap());
    assert_eq!(erasing.phase, Phase::Erasing);
    assert_eq!(erasing.version, "0.3.50");
    assert_eq!(erasing.deny_generation, Some(4));
    assert!(!erasing.services_enabled);
    let erased =
        stored(transition(Some(&erasing), &request(Step::Postun, 0, &older, None)).unwrap());
    assert_eq!(erased.phase, Phase::Erased);
    match transition(Some(&erased), &request(Step::Preun, 0, &older, None)).unwrap() {
        Outcome::Keep(kept) => assert_eq!(kept.generation, erased.generation),
        Outcome::Store(_) => panic!("repeated erase wrote a generation"),
    }
    assert_eq!(
        transition(Some(&erased), &request(Step::Preun, 0, &newer, None)).unwrap_err(),
        Error::Ownership
    );
    let release = PackageId::new("aegis-client", 0, "0.3.50", "1.el9_8", "x86_64").unwrap();
    assert_eq!(release.release, "1.el9_8");
}

#[test]
fn interrupted_pre_for_a_different_package_is_not_replaced() {
    let first = package("0.3.50", "1.el9", 0);
    let opened = stored(transition(None, &request(Step::Pre, 1, &first, None)).unwrap());
    let other = package("0.3.51", "1.el9", 0);
    assert_eq!(
        transition(Some(&opened), &request(Step::Pre, 1, &other, None)).unwrap_err(),
        Error::Ownership
    );
    let retry = transition(Some(&opened), &request(Step::Pre, 1, &first, None)).unwrap();
    assert!(matches!(retry, Outcome::Keep(_)));
}

#[test]
fn an_install_cut_before_its_seal_is_erased_or_reinstalled() {
    let package = package("0.3.50", "1.el9", 0);
    let erasing = stored(transition(None, &request(Step::Preun, 0, &package, None)).unwrap());
    assert_eq!(erasing.phase, Phase::Erasing);
    assert_eq!(erasing.generation, 1);
    assert_eq!(
        transition(None, &request(Step::Preun, 0, &package, Some(4))).unwrap_err(),
        Error::Ownership
    );
    let opened = stored(transition(None, &request(Step::Pre, 2, &package, None)).unwrap());
    assert_eq!(opened.intent, Intent::Install);
    let sealed =
        stored(transition(Some(&opened), &request(Step::Post, 2, &package, None)).unwrap());
    assert_eq!(sealed.phase, Phase::Sealed);
    assert_eq!(
        transition(None, &request(Step::Post, 2, &package, None)).unwrap_err(),
        Error::Ownership
    );
}

#[test]
fn an_erase_cut_after_its_helper_is_finished_by_a_reinstall() {
    let mut current = install("0.3.50");
    current.deny_generation = Some(4);
    let package = package("0.3.50", "1.el9", 0);
    let erasing =
        stored(transition(Some(&current), &request(Step::Preun, 0, &package, None)).unwrap());
    // With the helper still there %pre opens a generation, without it %post seals one.
    let opened =
        stored(transition(Some(&erasing), &request(Step::Pre, 2, &package, None)).unwrap());
    assert_eq!(opened.phase, Phase::Pre);
    assert_eq!(opened.deny_generation, Some(4));
    let sealed =
        stored(transition(Some(&erasing), &request(Step::Post, 2, &package, None)).unwrap());
    assert_eq!(sealed.phase, Phase::Sealed);
    assert_eq!(sealed.deny_generation, Some(4));
}

#[test]
fn an_upgrade_cut_with_two_versions_is_finished() {
    let current = install("0.3.50");
    let old = package("0.3.50", "1.el9", 0);
    let new = package("0.3.51", "1.el9", 0);
    let opened = stored(transition(Some(&current), &request(Step::Pre, 2, &new, None)).unwrap());
    // Erase of the old version: the open generation of the new one stays.
    for step in [Step::Preun, Step::Postun] {
        for count in [1, 2, 3] {
            match transition(Some(&opened), &request(step, count, &old, None)).unwrap() {
                Outcome::Keep(kept) => assert_eq!(kept, opened),
                Outcome::Store(_) => panic!("a remaining package changed the ledger"),
            }
        }
    }
    let same = transition(Some(&opened), &request(Step::Pre, 2, &new, None)).unwrap();
    assert!(matches!(same, Outcome::Keep(_)));
    // The scriptlet passes 2 for more: a ledger with 3 would lock an older helper out.
    for step in [Step::Pre, Step::Post] {
        let refused = transition(Some(&opened), &request(step, 3, &new, None));
        assert_eq!(refused.unwrap_err(), Error::Format);
    }
    let sealed = stored(transition(Some(&opened), &request(Step::Post, 2, &new, None)).unwrap());
    assert_eq!(sealed.phase, Phase::Sealed);
    let back = stored(transition(Some(&opened), &request(Step::Pre, 2, &old, None)).unwrap());
    assert_eq!(back.intent, Intent::Downgrade);
    // The whole removal: both versions, the last one closes the ledger.
    let erasing = stored(transition(Some(&opened), &request(Step::Preun, 0, &new, None)).unwrap());
    assert_eq!(erasing.phase, Phase::Erasing);
}

fn argv(step: &str, count: &str, version: &str, deny: &str) -> Vec<String> {
    [
        "txn",
        "--step",
        step,
        "--count",
        count,
        "--name",
        "aegis-client",
        "--epoch",
        "0",
        "--version",
        version,
        "--release",
        "1.el9",
        "--arch",
        "x86_64",
        "--helper",
        HELPER,
        "--prior-deny",
        deny,
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}
