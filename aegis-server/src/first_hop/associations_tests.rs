use super::*;

const GRACE: Duration = Duration::from_millis(500);
const STALE: Duration = Duration::from_secs(30);

fn table(capacity: usize, per_prefix: usize) -> Associations<bool> {
    Associations::new(Bounds {
        capacity,
        per_prefix,
        grace: GRACE,
        stale: STALE,
    })
}

/// Client `index`, each in its own IPv4 /24.
fn spread(index: u32) -> SocketAddr {
    SocketAddr::from(((0x0a00_0001 + (index << 8)).to_be_bytes(), 4000))
}

/// A datagram from `peer`; `answered` is whether it was sent a reply before.
fn datagram(table: &mut Associations<bool>, peer: SocketAddr, now: Instant, answered: bool) {
    assert!(table.touch(peer, now, |_| answered).is_some());
}

fn check<T>(table: &Associations<T>) {
    let count = table.entries.len();
    assert!(count <= table.bounds.capacity);
    assert_eq!(table.all.len(), count);
    assert_eq!(
        table.prefixes.values().map(Order::len).sum::<usize>(),
        count
    );
    assert!(table
        .prefixes
        .values()
        .all(|order| (1..=table.bounds.per_prefix).contains(&order.len())));
}

#[test]
fn a_flood_of_forged_sources_does_not_keep_a_new_client_out() {
    let mut table = table(64, 16);
    let start = Instant::now();
    let honest = spread(9999);
    table.insert(honest, true, start).unwrap();
    datagram(&mut table, honest, start, true);
    // Each forged source sends one datagram and never sees a reply.
    for index in 0..1000 {
        let _ = table.insert(spread(index), true, start);
    }
    assert_eq!(table.entries.len(), 64);
    let later = start + GRACE;
    let newcomer = spread(20_000);
    assert!(table.insert(newcomer, true, later).is_some());
    assert!(table.entries.contains_key(&honest), "proven clients stay");
    assert!(!table.entries.contains_key(&spread(0)), "the oldest went");
    assert!(table.entries.contains_key(&spread(1)));
    check(&table);
}

#[test]
fn an_unproven_client_has_one_round_trip_before_it_can_be_replaced() {
    let mut table = table(2, 2);
    let start = Instant::now();
    for index in 0..2 {
        table.insert(spread(index), true, start).unwrap();
    }
    let early = start + GRACE - Duration::from_millis(1);
    assert!(table.insert(spread(2), true, early).is_none());
    datagram(&mut table, spread(0), early, true);
    assert!(table.insert(spread(2), true, start + GRACE).is_some());
    assert!(table.entries.contains_key(&spread(0)));
    assert!(!table.entries.contains_key(&spread(1)));
    check(&table);
}

#[test]
fn proven_clients_yield_only_when_silent_for_long() {
    let mut table = table(2, 2);
    let start = Instant::now();
    for index in 0..2 {
        table.insert(spread(index), true, start).unwrap();
        datagram(&mut table, spread(index), start, true);
    }
    // Client 0 keeps talking; client 1 falls silent.
    let later = start + STALE;
    datagram(&mut table, spread(0), later - Duration::from_secs(1), false);
    let before = later - Duration::from_millis(1);
    assert!(table.insert(spread(2), true, before).is_none());
    assert!(table.insert(spread(2), true, later).is_some());
    assert!(table.entries.contains_key(&spread(0)));
    assert!(!table.entries.contains_key(&spread(1)));
    check(&table);
}

#[test]
fn datagrams_without_a_reply_prove_nothing() {
    let mut table = table(1, 1);
    let start = Instant::now();
    table.insert(spread(0), false, start).unwrap();
    for _ in 0..10 {
        datagram(&mut table, spread(0), start + GRACE, false);
    }
    assert!(table.insert(spread(1), false, start + GRACE).is_some());
    assert!(!table.entries.contains_key(&spread(0)));
    check(&table);
}

#[test]
fn one_prefix_is_bounded_and_replaces_only_its_own_associations() {
    for (inside, outside) in [
        ("198.51.100", "203.0.113.1:1"),
        ("2001:db8:1:2:", "[2001:db8:1:3::1]:1"),
        ("::ffff:198.51.100", "[::ffff:203.0.113.1]:1"),
    ] {
        let member = |last: u8| -> SocketAddr {
            let ip: IpAddr = if inside.ends_with(':') {
                format!("{inside}:{last:x}")
            } else {
                format!("{inside}.{last}")
            }
            .parse()
            .unwrap();
            SocketAddr::new(ip, 4000)
        };
        let mut table = table(16, 4);
        let start = Instant::now();
        let other: SocketAddr = outside.parse().unwrap();
        table.insert(other, true, start).unwrap();
        for last in 1..=4 {
            table.insert(member(last), true, start).unwrap();
        }
        assert!(table.insert(member(5), true, start).is_none(), "{inside}");
        assert!(table.insert(member(5), true, start + GRACE).is_some());
        assert!(!table.entries.contains_key(&member(1)), "{inside}");
        assert!(table.entries.contains_key(&other), "{inside}");
        assert_eq!(table.entries.len(), 5);
        check(&table);
    }
}

#[test]
fn a_finished_session_frees_its_slot_but_not_that_of_its_successor() {
    let mut table = table(1, 1);
    let start = Instant::now();
    let old = table.insert(spread(0), true, start).unwrap();
    assert!(table.insert(spread(1), true, start + GRACE).is_some());
    let new = table.insert(spread(0), true, start + 2 * GRACE).unwrap();
    table.remove(spread(0), old);
    assert!(table.entries.contains_key(&spread(0)));
    table.remove(spread(0), new);
    assert!(table.entries.is_empty() && table.prefixes.is_empty());
    check(&table);
}
