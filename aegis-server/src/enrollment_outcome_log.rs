//! Authority journal of each enrollment outcome (audit finding 32): one line
//! per issuance and per refusal, by class only. A line names the operation
//! (`redeem`/`renew`), the proof purpose (`authorize`/`receipt`) and, for a
//! refusal, its class; the formatter's timestamp is its time. It never
//! names a device, request, invitation, certificate, profile or peer.
//! Refusals can be driven by anonymous peers, so each class is written at
//! most once per `REFUSAL_WINDOW` with the count it suppressed meanwhile.

use aegis_core::secure_channel::{
    enrollment::protocol::{Operation, ProofPurpose},
    enrollment_wire::{ExchangeResponse, FailureCode},
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(crate) const REFUSAL_WINDOW: Duration = Duration::from_secs(10);
const NEVER: u64 = u64::MAX;

/// What the authority knows about a request without identifying it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RequestClass {
    pub operation: &'static str,
    pub purpose: &'static str,
}

impl RequestClass {
    pub(crate) fn of(operation: Operation, purpose: ProofPurpose) -> Self {
        Self {
            operation: match operation {
                Operation::Redeem => "redeem",
                Operation::Renew => "renew",
            },
            purpose: match purpose {
                ProofPurpose::Authorize => "authorize",
                ProofPurpose::Receipt => "receipt",
            },
        }
    }
}

fn refusal_class(code: &FailureCode) -> (usize, &'static str) {
    match code {
        FailureCode::Rejected => (0, "rejected"),
        FailureCode::Busy => (1, "busy"),
        FailureCode::RecoveryRequired => (2, "recovery_required"),
        FailureCode::Unavailable => (3, "unavailable"),
    }
}

struct RefusalWindow {
    /// Seconds since `OutcomeLog::started` of the last written line.
    last: AtomicU64,
    suppressed: AtomicU64,
}

pub(crate) struct OutcomeLog {
    started: Instant,
    refusals: [RefusalWindow; 4],
}

impl OutcomeLog {
    pub(crate) fn new() -> Self {
        Self {
            started: Instant::now(),
            refusals: std::array::from_fn(|_| RefusalWindow {
                last: AtomicU64::new(NEVER),
                suppressed: AtomicU64::new(0),
            }),
        }
    }

    /// `Some(suppressed)` when this refusal class may write a line now.
    fn admit(&self, index: usize, now: u64) -> Option<u64> {
        let window = &self.refusals[index];
        let last = window.last.load(Ordering::Acquire);
        let due = last == NEVER || now >= last.saturating_add(REFUSAL_WINDOW.as_secs());
        if due
            && window
                .last
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(window.suppressed.swap(0, Ordering::AcqRel));
        }
        window.suppressed.fetch_add(1, Ordering::AcqRel);
        None
    }

    pub(crate) fn record(&self, request: RequestClass, response: &ExchangeResponse) {
        self.record_at(request, response, self.started.elapsed().as_secs());
    }

    fn record_at(&self, request: RequestClass, response: &ExchangeResponse, now: u64) {
        match response {
            ExchangeResponse::Issued { .. } => tracing::info!(
                event_code = "enrollment_issued",
                operation = request.operation,
                purpose = request.purpose,
                "enrollment authority issued a device certificate"
            ),
            ExchangeResponse::Failed { code } => {
                let (index, class) = refusal_class(code);
                if let Some(suppressed) = self.admit(index, now) {
                    tracing::warn!(
                        event_code = "enrollment_refused",
                        class,
                        operation = request.operation,
                        purpose = request.purpose,
                        suppressed,
                        "enrollment authority refused a request"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    struct Writer(Arc<Mutex<Vec<u8>>>);
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Writer;
        fn make_writer(&'a self) -> Writer {
            Writer(self.0.clone())
        }
    }
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn refusals_are_written_once_per_window_with_the_suppressed_count() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let log = OutcomeLog::new();
        let renew = RequestClass::of(Operation::Renew, ProofPurpose::Authorize);
        let busy = ExchangeResponse::Failed {
            code: FailureCode::Busy,
        };
        let rejected = ExchangeResponse::Failed {
            code: FailureCode::Rejected,
        };
        tracing::subscriber::with_default(subscriber, || {
            for second in [0, 1, 2, 9] {
                log.record_at(renew, &busy, second);
            }
            // Another class has its own window.
            log.record_at(renew, &rejected, 3);
            log.record_at(renew, &busy, 10);
        });
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3, "{output}");
        assert!(lines[0].contains("class=\"busy\"") && lines[0].contains("suppressed=0"));
        assert!(
            lines[0].contains("operation=\"renew\"") && lines[0].contains("purpose=\"authorize\"")
        );
        assert!(lines[1].contains("class=\"rejected\"") && lines[1].contains("suppressed=0"));
        assert!(lines[2].contains("class=\"busy\"") && lines[2].contains("suppressed=3"));
    }
}
