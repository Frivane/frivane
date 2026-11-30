//! Isolated allocator regression: no other crate tests share this allocator.
use aegis_core::traffic_privacy::poisson_channel::{Prepared, Settings};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tokio::time::{Duration, Instant};
use zeroize::Zeroizing;

struct Measured;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static LARGE: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Measured {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let live = LIVE.fetch_add(layout.size(), SeqCst) + layout.size();
            PEAK.fetch_max(live, SeqCst);
            if layout.size() >= 1024 {
                LARGE.fetch_add(1, SeqCst);
            }
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), SeqCst);
        unsafe { System.dealloc(p, layout) };
    }
}
#[global_allocator]
static ALLOCATOR: Measured = Measured;

#[test]
fn saturated_preparation_has_no_large_allocations_and_releases_books() {
    let s = Settings {
        lambda_pps: 200,
        delta_pps: 20,
        reference_epsilon_milli: 500,
        service_mu_pps: 2000,
        buffering_ms: 200,
        block_ms: 100,
        bits_per_block: 6,
        payload_capacity: 1,
        max_word_events: 128,
        fifo_packets: 2048,
        total_packets: 8192,
        packet_bytes: 128,
        ready_lead_ms: 200,
        clock_uncertainty_us: 10_000,
        release_lateness_us: 10_000,
        drain_ms: 200,
        finalize_ms: 1000,
        precision_poll_budget: 2_000_000,
    };
    let end = Instant::now() + Duration::from_secs(60);
    let mut held = Vec::new();
    loop {
        let before = LARGE.load(SeqCst);
        match Prepared::new(s.clone(), Zeroizing::new([1; 32]), end) {
            Ok(p) => {
                held.push(p);
                assert!(held.len() < 32);
            }
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::OutOfMemory);
                assert_eq!(
                    LARGE.load(SeqCst),
                    before,
                    "refusal allocated book/draw buffers"
                );
                break;
            }
        }
    }
    let live = LIVE.load(SeqCst);
    drop(held);
    assert!(LIVE.load(SeqCst) < live);
    assert!(Prepared::new(s, Zeroizing::new([1; 32]), end).is_ok());
    eprintln!("Poisson peak allocated heap: {} bytes", PEAK.load(SeqCst));
    #[cfg(target_os = "linux")]
    for line in std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
    {
        if line.starts_with("VmHWM:") || line.starts_with("VmRSS:") {
            eprintln!("{line}");
        }
    }
}
