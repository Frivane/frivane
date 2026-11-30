//! Process-local admission for live Poisson heap/work, separate from actor caps.
//! Estimates cover owned buffers, not allocator metadata, TLS or process RSS.
use std::io;
use std::sync::{Arc, LazyLock, Mutex};

/// Bytes of every live Poisson preparation in this process together.
pub(crate) const PROCESS_MAX_BYTES: usize = 128 * 1024 * 1024;
/// Work steps of every live Poisson preparation in this process together.
pub(crate) const PROCESS_MAX_WORK: usize = 32_000_000;

/// Unit tests run many Poisson sessions at once in one process, which a
/// production process does not; with the production cap they refuse each
/// other. Their shared budget is wider, and
/// `concurrent_preparation_refuses_before_book_allocation` checks the
/// production cap on a budget of its own. A non-test build uses the cap.
#[cfg(test)]
const TEST_PROCESS_SHARE: usize = 64;
#[cfg(not(test))]
const TEST_PROCESS_SHARE: usize = 1;

pub(crate) static POISSON: LazyLock<PreparationBudget> = LazyLock::new(|| {
    PreparationBudget::new(
        PROCESS_MAX_BYTES * TEST_PROCESS_SHARE,
        PROCESS_MAX_WORK * TEST_PROCESS_SHARE,
    )
});

pub(crate) struct PreparationBudget {
    state: Arc<Mutex<State>>,
}
struct State {
    bytes: usize,
    work: usize,
    max_bytes: usize,
    max_work: usize,
}
pub(crate) struct PreparationPermit {
    state: Arc<Mutex<State>>,
    bytes: usize,
    work: usize,
}
impl PreparationBudget {
    pub(crate) fn new(max_bytes: usize, max_work: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                bytes: 0,
                work: 0,
                max_bytes,
                max_work,
            })),
        }
    }
    pub(crate) fn reserve(&self, bytes: usize, work: usize) -> io::Result<PreparationPermit> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| io::Error::other("poisson preparation lock"))?;
        let next_bytes = s.bytes.checked_add(bytes).filter(|n| *n <= s.max_bytes);
        let next_work = s.work.checked_add(work).filter(|n| *n <= s.max_work);
        let (Some(next_bytes), Some(next_work)) = (next_bytes, next_work) else {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "poisson preparation capacity",
            ));
        };
        s.bytes = next_bytes;
        s.work = next_work;
        Ok(PreparationPermit {
            state: self.state.clone(),
            bytes,
            work,
        })
    }
}
impl Drop for PreparationPermit {
    fn drop(&mut self) {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.bytes -= self.bytes;
        s.work -= self.work;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refusal_is_transactional_and_drop_releases_exact_reservation() {
        let b = PreparationBudget::new(100, 10);
        let a = b.reserve(70, 7).unwrap();
        assert!(b.reserve(31, 1).is_err());
        assert!(b.reserve(1, 4).is_err());
        assert!(b.reserve(usize::MAX, 1).is_err());
        let c = b.reserve(30, 3).unwrap();
        drop(a);
        let a = b.reserve(70, 7).unwrap();
        assert!(b.reserve(1, 0).is_err());
        drop((a, c));
        assert!(b.reserve(100, 10).is_ok());
    }
    #[tokio::test]
    async fn cancellation_keeps_permit_until_owned_task_is_destroyed() {
        let b = PreparationBudget::new(1, 1);
        let permit = b.reserve(1, 1).unwrap();
        let task = tokio::spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        });
        task.abort();
        assert!(b.reserve(1, 1).is_err());
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(b.reserve(1, 1).is_ok());
    }
}
