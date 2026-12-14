use super::*;

const IDS: [&str; 3] = ["a", "b", "c"];

fn measured(preference: &mut Preference, id: &str, millis: u64, times: u32, now: u64) {
    for _ in 0..times {
        preference.opened(id, millis * 1_000, now);
    }
}

#[test]
fn without_samples_there_is_no_opinion() {
    assert_eq!(Preference::default().choose(&IDS, 100), None);
}

#[test]
fn a_clearly_faster_server_takes_over_after_the_hold() {
    let mut preference = Preference::default();
    measured(&mut preference, "b", 80, 3, 100);
    measured(&mut preference, "a", 40, 3, 100);
    // "a" opened last and is current; "b" is slower: stays.
    assert_eq!(preference.choose(&IDS, 200).as_deref(), Some("a"));
    measured(&mut preference, "b", 80, 1, 300);
    // A failover made "b" current; "a" is faster but the hold is not over.
    assert_eq!(
        preference.choose(&IDS, 300 + HOLD_SECS - 1).as_deref(),
        Some("b")
    );
    assert_eq!(
        preference.choose(&IDS, 300 + HOLD_SECS).as_deref(),
        Some("a")
    );
}

#[test]
fn similar_servers_never_alternate() {
    let mut preference = Preference::default();
    measured(&mut preference, "a", 50, 3, 100);
    measured(&mut preference, "b", 58, 3, 100);
    let mut now = 100;
    let mut seen = Vec::new();
    for round in 0..20 {
        now += HOLD_SECS;
        let current = preference.choose(&IDS, now).unwrap();
        // Only the server in use is measured, with noise around its speed.
        let noisy = if round % 2 == 0 { 66 } else { 50 };
        measured(&mut preference, &current, noisy, 1, now);
        seen.push(current);
    }
    assert!(seen.iter().all(|id| id == "b"), "{seen:?}");
}

#[test]
fn a_small_absolute_gain_is_not_a_reason_to_move() {
    let mut preference = Preference::default();
    measured(&mut preference, "a", 6, 3, 100);
    measured(&mut preference, "b", 12, 3, 100);
    // "b" is current (opened last), "a" is half its time but only 6 ms faster.
    assert_eq!(
        preference.choose(&IDS, 100 + HOLD_SECS).as_deref(),
        Some("b")
    );
}

#[test]
fn stale_or_scarce_samples_do_not_count_and_removed_servers_are_forgotten() {
    let mut preference = Preference::default();
    measured(&mut preference, "a", 200, 3, 100);
    measured(&mut preference, "b", 20, 2, 100);
    measured(&mut preference, "a", 200, 1, 100);
    assert_eq!(
        preference.choose(&IDS, 100 + HOLD_SECS).as_deref(),
        Some("a")
    );
    let later = 100 + STALE_SECS + 1;
    measured(&mut preference, "c", 30, 3, later);
    measured(&mut preference, "a", 200, 1, later);
    // "a" restarted its average after going stale, "c" is fresh and faster.
    assert_eq!(
        preference.choose(&IDS, later + HOLD_SECS).as_deref(),
        Some("c")
    );
    preference.retain(&["a", "b"]);
    // The current server left; "a" has one fresh sample, "b" only stale ones.
    assert_eq!(preference.choose(&["a", "b"], later + HOLD_SECS), None);
}
