//! Product-mode growth, actual H2 credit, and the unchanged session bound.
use super::super::tests::{conn_at, exchange, Lines, Send, Sim, Window, BOUND, OPEN_LINE, RTT};
use super::super::*;

fn product_pool() -> (Arc<PoolWindow>, Arc<Lines>) {
    let lines = Arc::new(Lines::default());
    let pool = PoolWindow::new_with_mode(WindowMode::default(), lines.clone());
    assert_eq!(pool.mode(), WindowMode::Fixed);
    (pool, lines)
}

#[test]
fn fixed_grows_to_256_kib_and_never_further() {
    let (pool, lines) = product_pool();
    let conn = conn_at(RTT);
    let start = Instant::now();
    let mut sim = Sim::new(&pool, &conn, start);
    assert_eq!(sim.target, 131_072);
    for tick in 0..1600 {
        let now = start + RTT / 8 * tick;
        sim.release(sim.target / 8 * 3 / 4, now);
        assert!(sim.target <= 262_144);
        assert!(sim.peer + sim.unreleased <= 131_072 + sim.policy.charged_for_test());
    }
    assert_eq!(sim.target, 262_144, "a bound flow must actually grow");
    assert_eq!(pool.stats().high, 262_144);
    assert_eq!(pool.stats().used, 131_072);
    assert!(conn.bulk(start + RTT / 8 * 1599));
    drop(sim);
    assert_eq!(pool.stats().used, 0);
    for event in ["pool_rtt", "pool_queue", "flow_bulk", "flow_queue"] {
        assert!(!lines.of(event).is_empty(), "{event}");
    }
}

#[tokio::test(start_paused = true)]
async fn fixed_credit_grows_over_real_h2_without_crossing_256_kib() {
    let (pool, _) = product_pool();
    let report = exchange(
        OPEN_LINE,
        Window::Policy,
        vec![Send::Bulk(Duration::from_secs(20))],
        pool.clone(),
        conn_at(RTT),
    )
    .await;
    println!("fixed product {report:?}");
    assert!(report.credit_high > 131_072, "{report:?}");
    assert!(report.credit_high <= 262_144, "{report:?}");
    assert_eq!(report.stats.high, 262_144);
    assert_eq!(report.stats.high_used, 131_072);
    assert_eq!(pool.stats().used, 0, "closed stream returns its charge");
}

#[test]
fn fixed_streams_share_seven_mib_and_release_it_on_close() {
    let (pool, _) = product_pool();
    let start = Instant::now();
    let mut streams = Vec::new();
    for _ in 0..64 {
        let mut sim = Sim::new(&pool, &conn_at(RTT), start);
        sim.drive(&pool, (start, RTT * 100), RTT, BOUND, u32::MAX);
        assert!(sim.target <= 262_144);
        streams.push(sim);
        assert!(pool.stats().used <= 7 * 1024 * 1024);
    }
    assert_eq!(pool.stats().budget, 7 * 1024 * 1024);
    assert_eq!(pool.stats().used, 7 * 1024 * 1024);
    assert!(pool.stats().denied > 0, "budget pressure must refuse steps");
    let first = streams.remove(0);
    let returned = first.policy.charged_for_test();
    drop(first);
    assert!(returned > 0);
    assert_eq!(pool.stats().used, 7 * 1024 * 1024 - returned);
    drop(streams);
    assert_eq!(pool.stats().used, 0);
}

#[test]
fn fixed_keeps_queue_and_idle_reclamation() {
    let (pool, _) = product_pool();
    let start = Instant::now();
    let mut sim = Sim::new(&pool, &conn_at(RTT), start);
    let now = sim.drive(&pool, (start, RTT * 40), RTT, BOUND, u32::MAX);
    assert_eq!(sim.target, 262_144);
    let now = sim.drive(&pool, (now, RTT * 15), RTT, (3, 8), u32::MAX);
    assert_eq!(sim.target, 131_072, "standing queue gives growth back");
    sim.drive(&pool, (now, RTT * 100), RTT, (0, 1), 0);
    assert_eq!(sim.target, 131_072);
    drop(sim);
    assert_eq!(pool.stats().used, 0);
}
