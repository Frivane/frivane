//! Audit 19: per-session Brain reads and touched updates do not clone the
//! bounded snapshot or allocate per retained row. Counts only this thread.
use aegis_core::brain::{Brain, StrategyKey};
use aegis_core::{AsyncStateStore, StrategyStatsV2};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;
thread_local! {
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT.with(|count| count.set(count.get().map(|n| n + 1)));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        COUNT.with(|count| count.set(count.get().map(|n| n + 1)));
        unsafe { System.realloc(ptr, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn key(index: u32) -> StrategyKey {
    let octets = index.to_be_bytes();
    StrategyKey::for_target(
        format!("10.{}.{}.{}:443", octets[1], octets[2], octets[3])
            .parse()
            .unwrap(),
        &format!("retained-{index}.example"),
        443,
        Some(&format!("retained-{index}.example")),
        true,
    )
}

async fn brain_with_rows(rows: u32) -> Brain {
    let store = AsyncStateStore::ephemeral();
    store
        .update(|snapshot| {
            for index in 0..rows {
                let retained = key(index);
                let hash = retained.hash_key();
                snapshot.strategy_stats.insert(
                    format!("{hash}|passthrough"),
                    StrategyStatsV2 {
                        trials: 3,
                        successes: 2,
                        ..Default::default()
                    },
                );
                snapshot.key_registry.insert(hash, retained);
            }
        })
        .await;
    Brain::new(0.0, vec!["passthrough".into(), "ttl_desync".into()], store)
}

async fn measured<F: std::future::Future>(work: F) -> usize {
    COUNT.with(|count| count.set(Some(0)));
    let _ = work.await;
    COUNT.with(|count| count.replace(None).unwrap())
}

#[tokio::test(flavor = "current_thread")]
async fn selection_advisory_and_touched_update_do_not_scale_allocations_with_rows() {
    let probe = key(1_000_000);
    let mut costs = Vec::new();
    for rows in [64, 4000] {
        let brain = brain_with_rows(rows).await;
        // Warm one-time lazy state outside the measured window.
        brain.select_order(&probe).await;
        brain.record_success(&probe, "passthrough", 10, 100).await;
        let select = measured(brain.select_order(&probe)).await;
        let advisory = measured(brain.direct_session_advisory(&probe)).await;
        let update = measured(brain.record_success(&probe, "passthrough", 10, 100)).await;
        eprintln!("rows {rows}: select {select}, advisory {advisory}, touched update {update}");
        costs.push((select, advisory, update));
    }
    let (small, large) = (costs[0], costs[1]);
    // 3936 more retained rows in each of two maps. A clone or a per-row key
    // allocation costs at least one allocation per extra row.
    assert!(
        large.0 < small.0 + 256,
        "selection allocations grew with retained rows: {small:?} -> {large:?}"
    );
    assert!(
        large.1 < small.1 + 256,
        "advisory allocations grew with retained rows: {small:?} -> {large:?}"
    );
    assert!(
        large.2 < small.2 + 256,
        "touched update allocations grew with retained rows: {small:?} -> {large:?}"
    );
}
