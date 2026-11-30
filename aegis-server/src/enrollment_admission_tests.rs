use super::*;

const GRACE: Duration = Duration::from_secs(5);

fn v4(last: u8) -> Source {
    Source::of(IpAddr::from([198, 51, 100, last]))
}

fn held(admission: &FairAdmission, source: Source) -> usize {
    lock(&admission.state).held(source)
}

fn total(admission: &FairAdmission) -> usize {
    lock(&admission.state).holders.len()
}

fn admit(admission: &FairAdmission, source: Source, now: Instant) -> (Option<Lease>, Decision) {
    admission.admit_at(source, now)
}

fn was_displaced(lease: &Lease) -> bool {
    use std::future::Future;
    let notified = lease.displaced.notified();
    tokio::pin!(notified);
    let waker = futures::task::noop_waker();
    let mut context = std::task::Context::from_waker(&waker);
    notified.as_mut().poll(&mut context).is_ready()
}

#[test]
fn ipv6_sources_are_a_slash_64_and_mapped_ipv4_is_the_ipv4_address() {
    let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
    let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
    let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(Source::of(a), Source::of(b));
    assert_ne!(Source::of(a), Source::of(c));
    let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
    assert_eq!(Source::of(mapped), v4(7));
    assert_ne!(v4(7), v4(8));
    assert_eq!(Source::of_client(None), Source::Unknown);
}

#[test]
fn one_source_holds_at_most_its_share_and_others_still_enter() {
    let admission = FairAdmission::new(32, 8, GRACE, "test");
    let now = Instant::now();
    let mut leases = Vec::new();
    for _ in 0..8 {
        let (lease, decision) = admit(&admission, v4(66), now);
        assert_eq!(decision, Decision::Admitted);
        leases.push(lease.unwrap());
    }
    // Young holders are not displaced, so the ninth is refused outright.
    let (lease, decision) = admit(&admission, v4(66), now + GRACE / 2);
    assert!(lease.is_none());
    assert_eq!(decision, Decision::Refused);
    assert_eq!(held(&admission, v4(66)), 8);
    for source in 1..=24 {
        let (lease, decision) = admit(&admission, v4(source), now);
        assert_eq!(decision, Decision::Admitted);
        leases.push(lease.unwrap());
    }
    assert_eq!(total(&admission), 32);
    assert!(leases.iter().all(|lease| !was_displaced(lease)));
}

#[test]
fn a_source_at_its_bound_replaces_only_its_own_oldest_quiet_holder() {
    let admission = FairAdmission::new(32, 2, GRACE, "test");
    let start = Instant::now();
    let (first, _) = admit(&admission, v4(66), start);
    let (second, _) = admit(&admission, v4(66), start + Duration::from_secs(1));
    let (other, _) = admit(&admission, v4(1), start);
    let (third, decision) = admit(&admission, v4(66), start + GRACE);
    assert_eq!(decision, Decision::Displaced);
    assert!(was_displaced(first.as_ref().unwrap()));
    assert!(!was_displaced(second.as_ref().unwrap()));
    assert!(!was_displaced(other.as_ref().unwrap()));
    assert!(third.is_some());
    assert_eq!(held(&admission, v4(66)), 2);
    // The displaced owner dropping its lease later releases nothing twice.
    drop(first);
    assert_eq!(held(&admission, v4(66)), 2);
    assert_eq!(total(&admission), 3);
}

#[test]
fn a_full_pool_yields_to_a_smaller_source_from_the_largest_one_after_grace() {
    let admission = FairAdmission::new(4, 4, GRACE, "test");
    let start = Instant::now();
    let a1 = admit(&admission, v4(1), start).0.unwrap();
    let a2 = admit(&admission, v4(1), start + Duration::from_millis(1))
        .0
        .unwrap();
    let b = admit(&admission, v4(2), start).0.unwrap();
    let c = admit(&admission, v4(3), start).0.unwrap();
    // Before the grace nobody is displaceable.
    let (refused, decision) = admit(&admission, v4(4), start + GRACE / 2);
    assert!(refused.is_none());
    assert_eq!(decision, Decision::Refused);
    // After it, the largest source loses its oldest holder.
    let (d, decision) = admit(&admission, v4(4), start + GRACE * 2);
    assert_eq!(decision, Decision::Displaced);
    assert!(d.is_some());
    assert!(was_displaced(&a1));
    assert!(!was_displaced(&a2) && !was_displaced(&b) && !was_displaced(&c));
    // Now every source holds one. A source never takes from an equal one: it
    // may only replace its own quiet holder.
    let (again, decision) = admit(&admission, v4(2), start + GRACE * 3);
    assert_eq!(decision, Decision::Displaced);
    assert!(again.is_some());
    assert!(was_displaced(&b));
    assert!(!was_displaced(&a2) && !was_displaced(&c));
    // A source holding nothing takes the oldest quiet holder of one that
    // holds more than it.
    let (e, decision) = admit(&admission, v4(5), start + GRACE * 3);
    assert_eq!(decision, Decision::Displaced);
    assert!(e.is_some());
    assert!(was_displaced(&c));
    assert!(!was_displaced(&a2));
    assert_eq!(total(&admission), 4);
}

#[test]
fn a_holder_inside_signing_is_never_displaced() {
    let admission = FairAdmission::new(2, 2, GRACE, "test");
    let start = Instant::now();
    let first = admit(&admission, v4(1), start).0.unwrap();
    let second = admit(&admission, v4(1), start).0.unwrap();
    let guard_one = first.protect_if_live().unwrap();
    let guard_two = second.protect_if_live().unwrap();
    let (refused, decision) = admit(&admission, v4(2), start + GRACE * 4);
    assert_eq!(decision, Decision::Refused);
    assert!(refused.is_none());
    drop(guard_two);
    let (admitted, decision) = admit(&admission, v4(2), start + GRACE * 4);
    assert_eq!(decision, Decision::Displaced);
    assert!(admitted.is_some());
    assert!(!was_displaced(&first));
    assert!(was_displaced(&second));
    drop(guard_one);
}

#[tokio::test]
async fn a_waiting_owner_learns_of_its_displacement() {
    let admission = FairAdmission::new(1, 1, Duration::ZERO, "test");
    let old = admission.admit(v4(1)).unwrap();
    let new = {
        let waiting = old.displaced();
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut waiting)
                .await
                .is_err(),
            "no signal without a displacement"
        );
        let new = admission.admit(v4(2)).unwrap();
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("displaced owner is signalled");
        new
    };
    drop(old);
    assert_eq!(total(&admission), 1);
    drop(new);
    assert_eq!(total(&admission), 0);
}

/// Review P2: a holder displaced before it asks for protection must be
/// refused, so a stale lease can never enter issuer signing.
#[test]
fn a_displaced_lease_cannot_be_protected_afterwards() {
    let admission = FairAdmission::new(1, 1, Duration::ZERO, "test");
    let start = Instant::now();
    let a = admit(&admission, v4(1), start).0.unwrap();
    let (b, decision) = admit(&admission, v4(2), start);
    assert_eq!(decision, Decision::Displaced);
    assert!(was_displaced(&a));
    assert!(
        a.protect_if_live().is_none(),
        "a displaced holder must not enter signing"
    );
    let b = b.unwrap();
    let guard = b.protect_if_live();
    assert!(guard.is_some(), "the live holder is protected");
    let (c, decision) = admit(&admission, v4(3), start + Duration::from_secs(60));
    assert_eq!(decision, Decision::Refused, "a protected holder stays");
    assert!(c.is_none());
    drop(guard);
}
