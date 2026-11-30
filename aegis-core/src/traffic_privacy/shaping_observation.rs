//! Private, opt-in local diagnostics. No payload, address, callback or wire sink.
//! Recording uses try_lock once: contention loses a sample, never waits for a
//! reader. Snapshots must report losses. Quantiles are log2 bucket upper bounds,
//! not exact percentiles. Sampler/write brackets include scheduling, not CPU-only
//! time or peer delivery. Storage is constant regardless of streams or slots.
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use tokio::time::Instant;

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Metric {
    LatenessNs,
    WriteStallNs,
    QueueBytes,
    TailBytes,
    UsefulBytes,
    SamplerWallNs,
    SamplerFuel,
    AttemptNs,
    CleanupNs,
    Refused,
}
const METRICS: usize = 10;
#[derive(Clone, Copy)]
struct Histogram {
    bins: [u64; 65],
    count: u64,
    sum: u64,
    max: u64,
}
impl Default for Histogram {
    fn default() -> Self {
        Self {
            bins: [0; 65],
            count: 0,
            sum: 0,
            max: 0,
        }
    }
}
#[derive(Default)]
struct State {
    metrics: [Histogram; METRICS],
}
#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    dropped: AtomicU64,
}
#[derive(Clone, Default)]
pub struct LocalShapingObserver(Arc<Shared>);
#[derive(Debug, serde::Serialize)]
pub struct Summary {
    pub count: u64,
    pub sum: u64,
    pub max: u64,
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
}
#[derive(Debug, serde::Serialize)]
pub struct Snapshot {
    /// Order is Metric's discriminant; values are bytes, ns, fuel or refusals.
    pub metrics: Vec<Summary>,
    pub dropped_samples: u64,
}
impl LocalShapingObserver {
    pub fn record(&self, metric: Metric, value: u64) {
        if let Ok(mut state) = self.0.state.try_lock() {
            let h = &mut state.metrics[metric as usize];
            let bin = (64 - value.leading_zeros()) as usize;
            h.bins[bin] = h.bins[bin].saturating_add(1);
            h.count = h.count.saturating_add(1);
            h.sum = h.sum.saturating_add(value);
            h.max = h.max.max(value);
        } else {
            self.0.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        let metrics = state
            .metrics
            .iter()
            .map(|h| {
                let quantile = |percent: u64| {
                    let rank = (u128::from(h.count) * u128::from(percent)).div_ceil(100);
                    if rank == 0 {
                        return 0;
                    }
                    let mut count = 0u128;
                    for (i, n) in h.bins.iter().enumerate() {
                        count += u128::from(*n);
                        if count >= rank {
                            return if i == 64 { u64::MAX } else { (1u64 << i) - 1 };
                        }
                    }
                    h.max
                };
                Summary {
                    count: h.count,
                    sum: h.sum,
                    max: h.max,
                    p50: quantile(50),
                    p95: quantile(95),
                    p99: quantile(99),
                }
            })
            .collect();
        Snapshot {
            metrics,
            dropped_samples: self.0.dropped.load(Ordering::Relaxed),
        }
    }
}
pub(crate) fn record(observer: &Option<LocalShapingObserver>, metric: Metric, value: u64) {
    if let Some(observer) = observer {
        observer.record(metric, value);
    }
}
pub(crate) fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}
pub(crate) struct Attempt {
    observer: Option<LocalShapingObserver>,
    start: Instant,
    pub success: bool,
    pub tail: u64,
}
impl Attempt {
    pub(crate) fn new(observer: Option<LocalShapingObserver>) -> Self {
        Self {
            observer,
            start: Instant::now(),
            success: false,
            tail: 0,
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        record(&self.observer, Metric::AttemptNs, ns(self.start));
        record(&self.observer, Metric::Refused, u64::from(!self.success));
        record(&self.observer, Metric::TailBytes, self.tail);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contended_observer_never_waits_for_snapshot_reader() {
        let observer = LocalShapingObserver::default();
        let held = observer.0.state.lock().unwrap();
        observer.record(Metric::LatenessNs, 1);
        drop(held);
        assert_eq!(observer.snapshot().dropped_samples, 1);
    }
}
