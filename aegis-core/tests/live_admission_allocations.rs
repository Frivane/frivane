//! Count only this test thread, not the harness or other test threads.
use aegis_core::research_topology::{GraphInput, LiveDependencyPolicy};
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

#[test]
fn live_admission_does_not_allocate_full_cascade_report() {
    let graph = GraphInput {
        nodes: (0..32).collect(),
        edges: (0..32)
            .flat_map(|a| (1..=4).map(move |d| [a, (a + d) % 32]))
            .collect(),
    };
    let policy = LiveDependencyPolicy {
        a: graph.clone(),
        b: graph,
        dependency_pairs: (0..32).map(|i| [i, i]).collect(),
        endpoint_nodes: (0..16).collect(),
        anchor_a: 31,
        anchor_b: 31,
        unavailable_a: vec![],
        unavailable_b: vec![],
    };
    let eligible: Vec<_> = (0..16).rev().collect();
    COUNT.with(|count| count.set(Some(0)));
    let admitted = policy.admit(16, &eligible).unwrap();
    let allocations = COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(admitted, eligible);
    assert!(
        allocations <= 128,
        "live admission allocated {allocations} times (budget 128)"
    );
    eprintln!("one-shot live admission incl. preparation: {allocations} allocations");

    let prepared = policy.prepare(16).unwrap();
    COUNT.with(|count| count.set(Some(0)));
    let admitted = prepared.admit(&eligible).unwrap();
    let allocations = COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(admitted, eligible);
    assert!(
        allocations <= 3,
        "prepared admission allocated {allocations} times (budget 3)"
    );
    eprintln!("prepared live admission: {allocations} allocations");
}
