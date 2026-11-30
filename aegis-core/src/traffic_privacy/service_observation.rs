//! Bounded FIFO witness: local duplex acceptance -> encoder admission -> local
//! frame write/flush completion. Never a peer-delivery or Internet-service proof.
use crate::research_export::{Boundary, Event, Exporter, Outcome, ResearchWork, Trace};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct ServiceObservation {
    pub accepted_bytes: u64,
    pub admitted_bytes: u64,
    pub locally_written_bytes: u64,
    pub peak_pre_admission_bytes: u64,
    pub peak_pending_bytes: u64,
    pub max_pre_admission_residence_ns: u64,
    pub max_residence_ns: u64,
    /// Acceptance -> local frame write/flush, under ONE original residence cap.
    pub max_total_residence_ns: u64,
    pub service_violation: bool,
}

/// Process-local numeric aggregate for the shared client/server carrier path.
/// An NC session opts in by installing its witness. Failed/cancelled streams
/// are retained too; no success-only selection, session IDs or targets.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct ServiceAggregate {
    pub streams: u64,
    pub violating_streams: u64,
    pub observation: ServiceObservation,
    pub counters_saturated: bool,
}
impl ServiceAggregate {
    fn record(&mut self, observed: ServiceObservation) {
        fn add(total: &mut u64, n: u64, saturated: &mut bool) {
            match total.checked_add(n) {
                Some(sum) => *total = sum,
                None => {
                    *total = u64::MAX;
                    *saturated = true;
                }
            }
        }
        add(&mut self.streams, 1, &mut self.counters_saturated);
        add(
            &mut self.violating_streams,
            u64::from(observed.service_violation),
            &mut self.counters_saturated,
        );
        let o = &mut self.observation;
        add(
            &mut o.accepted_bytes,
            observed.accepted_bytes,
            &mut self.counters_saturated,
        );
        add(
            &mut o.admitted_bytes,
            observed.admitted_bytes,
            &mut self.counters_saturated,
        );
        add(
            &mut o.locally_written_bytes,
            observed.locally_written_bytes,
            &mut self.counters_saturated,
        );
        o.peak_pre_admission_bytes = o
            .peak_pre_admission_bytes
            .max(observed.peak_pre_admission_bytes);
        o.peak_pending_bytes = o.peak_pending_bytes.max(observed.peak_pending_bytes);
        o.max_pre_admission_residence_ns = o
            .max_pre_admission_residence_ns
            .max(observed.max_pre_admission_residence_ns);
        o.max_residence_ns = o.max_residence_ns.max(observed.max_residence_ns);
        o.max_total_residence_ns = o
            .max_total_residence_ns
            .max(observed.max_total_residence_ns);
        o.service_violation |= observed.service_violation;
    }
}
static AGGREGATE: OnceLock<Mutex<ServiceAggregate>> = OnceLock::new();
fn aggregate() -> &'static Mutex<ServiceAggregate> {
    AGGREGATE.get_or_init(|| Mutex::new(ServiceAggregate::default()))
}
/// Finalized witnesses only (possibly delayed by an explicitly retained handle).
/// Peak fields are maxima per stream, not simultaneous process queue occupancy.
pub fn aggregate_snapshot() -> ServiceAggregate {
    *aggregate().lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn admission_never_restarts_accepted_byte_residence_cap() {
        let w = ServiceWitness::new(Duration::from_millis(10));
        let start = Instant::now();
        let mut s = w.0.lock().unwrap();
        s.accept(start, 1).unwrap();
        s.admit(start + Duration::from_millis(6), 1).unwrap();
        assert!(
            s.check(start + Duration::from_millis(11)).is_err(),
            "pre + post residence must share the original accepted-byte cap"
        );
        assert_eq!(s.observation.locally_written_bytes, 0);
    }
    #[test]
    fn aggregate_keeps_failed_prefix_and_per_stream_peaks_without_overflow() {
        let mut a = ServiceAggregate::default();
        let o = ServiceObservation {
            accepted_bytes: 10,
            admitted_bytes: 8,
            locally_written_bytes: 4,
            peak_pending_bytes: 8,
            max_residence_ns: 99,
            service_violation: true,
            ..Default::default()
        };
        a.record(o);
        a.record(ServiceObservation {
            accepted_bytes: 6,
            admitted_bytes: 6,
            locally_written_bytes: 6,
            peak_pending_bytes: 6,
            ..Default::default()
        });
        assert_eq!(a.streams, 2);
        assert_eq!(a.violating_streams, 1);
        assert_eq!(a.observation.locally_written_bytes, 10);
        assert_eq!(a.observation.peak_pending_bytes, 8);
        assert_eq!(a.observation.max_residence_ns, 99);
        a.observation.accepted_bytes = u64::MAX;
        a.record(o);
        assert!(a.counters_saturated);
        assert_eq!(a.observation.accepted_bytes, u64::MAX);
    }
    #[tokio::test(start_paused = true)]
    async fn fifo_pre_admission_age_and_post_admission_age_are_separate() {
        let w = ServiceWitness::new(Duration::from_millis(10));
        let start = Instant::now();
        let mut s = w.0.lock().unwrap();
        s.accept(start, 2).unwrap();
        s.accept(start + Duration::from_millis(1), 3).unwrap();
        s.admit(start + Duration::from_millis(3), 4).unwrap();
        s.completed(start + Duration::from_millis(5), 4).unwrap();
        s.admit(start + Duration::from_millis(6), 1).unwrap();
        s.completed(start + Duration::from_millis(8), 1).unwrap();
        assert_eq!(s.observation.max_pre_admission_residence_ns, 5_000_000);
        assert_eq!(s.observation.max_residence_ns, 2_000_000);
        assert_eq!(s.observation.peak_pre_admission_bytes, 5);
        assert_eq!(s.observation.peak_pending_bytes, 4);
        assert_eq!(s.observation.locally_written_bytes, 5);
    }
    #[tokio::test(start_paused = true)]
    async fn accepted_but_not_admitted_bytes_expire_without_admission() {
        let w = ServiceWitness::new(Duration::from_millis(10));
        let start = Instant::now();
        let mut s = w.0.lock().unwrap();
        s.accept(start, 1).unwrap();
        assert!(s.admit(start + Duration::from_millis(11), 1).is_err());
        assert_eq!(s.observation.admitted_bytes, 0);
        assert!(s.observation.service_violation);
    }
}

#[derive(Clone)]
pub struct ServiceWitness(pub(crate) Arc<Mutex<State>>);
pub(crate) struct State {
    pub(crate) observation: ServiceObservation,
    pre: VecDeque<(Instant, usize)>,
    pending: Option<Instant>,
    residence_started: Option<Instant>,
    cap: Duration,
    export: Option<Exporter>,
    trace: Option<Trace>,
    export_started: bool,
}
impl Drop for State {
    fn drop(&mut self) {
        aggregate()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(self.observation);
    }
}
impl ServiceWitness {
    pub(crate) fn with_export(self, export: Option<Exporter>) -> Self {
        if let Some(export) = export {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).export = Some(export);
        }
        self
    }
    pub(crate) fn new(cap: Duration) -> Self {
        Self(Arc::new(Mutex::new(State {
            observation: ServiceObservation::default(),
            pre: VecDeque::new(),
            pending: None,
            residence_started: None,
            cap,
            export: crate::research_export::process(),
            trace: None,
            export_started: false,
        })))
    }
    pub fn snapshot(&self) -> ServiceObservation {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).observation
    }
}
impl State {
    fn export_range(
        &mut self,
        now: Instant,
        boundary: Boundary,
        offset: u64,
        bytes: usize,
    ) -> io::Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        if !self.export_started {
            self.trace = Trace::optional(self.export.as_ref(), ResearchWork::NetworkCalculus)?;
            self.export_started = true;
        }
        if let Some(trace) = &mut self.trace {
            trace.record_at(
                Event::Range {
                    boundary,
                    offset,
                    bytes: bytes as u64,
                    residence_cap_ns: self.cap.as_nanos().min(u128::from(u64::MAX)) as u64,
                },
                now,
            )?;
        }
        Ok(())
    }
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        let o = self.observation;
        Trace::emit(&mut self.trace, || Event::End {
            outcome: if !o.service_violation && o.accepted_bytes == o.locally_written_bytes {
                Outcome::Complete
            } else {
                Outcome::Incomplete
            },
            source_eof: true,
            pending: o
                .accepted_bytes
                .saturating_sub(o.locally_written_bytes)
                .min(usize::MAX as u64) as usize,
        })
    }
    // One entry per positive write, hence at most buffer_bytes + payload_bytes
    // entries (a concurrent read may free duplex capacity before admission). The
    // caller holds this lock across duplex poll_write to order accept vs read.
    pub(crate) fn accept(&mut self, now: Instant, n: usize) -> io::Result<()> {
        if n == 0 {
            return Ok(());
        }
        let offset = self.observation.accepted_bytes;
        self.pre.push_back((now, n));
        self.observation.accepted_bytes += n as u64;
        self.observation.peak_pre_admission_bytes = self
            .observation
            .peak_pre_admission_bytes
            .max(self.observation.accepted_bytes - self.observation.admitted_bytes);
        self.export_range(now, Boundary::Accepted, offset, n)
    }
    fn age(&mut self, now: Instant, since: Instant, pre: bool) -> io::Result<()> {
        let age = now.duration_since(since);
        let ns = age.as_nanos().min(u128::from(u64::MAX)) as u64;
        let max = if pre {
            &mut self.observation.max_pre_admission_residence_ns
        } else {
            &mut self.observation.max_residence_ns
        };
        *max = (*max).max(ns);
        self.observation.max_total_residence_ns = self.observation.max_total_residence_ns.max(ns);
        if age > self.cap {
            self.observation.service_violation = true;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "local FIFO residence cap exceeded",
            ));
        }
        Ok(())
    }
    pub(crate) fn admit(&mut self, now: Instant, n: usize) -> io::Result<()> {
        self.export_range(now, Boundary::Admitted, self.observation.admitted_bytes, n)?;
        self.residence_started
            .get_or_insert(self.pre.front().map_or(now, |(t, _)| *t));
        let mut remaining = n;
        while remaining > 0 {
            let Some((since, size)) = self.pre.front().copied() else {
                break;
            };
            self.age(now, since, true)?;
            let taken = remaining.min(size);
            remaining -= taken;
            if taken == size {
                self.pre.pop_front();
            } else {
                self.pre.front_mut().unwrap().1 -= taken;
            }
        }
        self.pending.get_or_insert(now);
        self.observation.admitted_bytes += n as u64;
        self.observation.peak_pending_bytes = self
            .observation
            .peak_pending_bytes
            .max(self.observation.admitted_bytes - self.observation.locally_written_bytes);
        Ok(())
    }
    pub(crate) fn check(&mut self, now: Instant) -> io::Result<()> {
        if let Some(since) = self.pending {
            self.age(now, since, false)?;
        }
        // Also cover accepted bytes waiting behind an in-flight frame.
        if let Some((since, _)) = self.pre.front() {
            self.age(now, *since, true)?;
        }
        if let Some(since) = self.residence_started {
            let age = now.duration_since(since);
            self.observation.max_total_residence_ns = self
                .observation
                .max_total_residence_ns
                .max(age.as_nanos().min(u128::from(u64::MAX)) as u64);
            if age > self.cap {
                self.failed();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "local total FIFO residence cap exceeded",
                ));
            }
        }
        Ok(())
    }
    pub(crate) fn cutoff(&self) -> Option<Instant> {
        self.residence_started
            .into_iter()
            .chain(self.pre.front().map(|(t, _)| *t))
            .min()
            .map(|t| t + self.cap)
    }
    pub(crate) fn completed(&mut self, now: Instant, n: usize) -> io::Result<()> {
        let offset = self.observation.locally_written_bytes;
        // Preserve actual completion even if the research sink then fails.
        self.observation.locally_written_bytes += n as u64;
        self.export_range(now, Boundary::Flushed, offset, n)?;
        // Count a completed local write even if its final poll returned late.
        self.check(now)?;
        self.pending = None;
        self.residence_started = None;
        Ok(())
    }
    pub(crate) fn failed(&mut self) {
        self.observation.service_violation = true;
    }
}
