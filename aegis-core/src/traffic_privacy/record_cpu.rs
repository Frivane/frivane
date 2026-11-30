//! F35: bounded process-wide admission for per-record CPU phases, not wire I/O.
use std::{
    io,
    sync::{Arc, OnceLock},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{timeout_at, Instant},
};

const ACTIVE: usize = 16;
const WAITING: usize = 128;
const MAX_WORK: usize = 64 * 1024 * 1024;

#[derive(Clone)]
struct Owner {
    active: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
}

impl Owner {
    fn new(active: usize, waiting: usize) -> Self {
        Self {
            active: Arc::new(Semaphore::new(active)),
            waiting: Arc::new(Semaphore::new(waiting)),
        }
    }
    #[cfg(not(test))]
    fn global() -> Self {
        static OWNER: OnceLock<Owner> = OnceLock::new();
        OWNER.get_or_init(|| Self::new(ACTIVE, WAITING)).clone()
    }
}

#[cfg(test)]
tokio::task_local! { static TEST_OWNER: Owner; }

fn owner() -> Owner {
    #[cfg(test)]
    {
        if let Ok(owner) = TEST_OWNER.try_with(Clone::clone) {
            return owner;
        }
        test_owner::current()
    }
    #[cfg(not(test))]
    Owner::global()
}

pub(super) struct RecordCpu {
    _permit: OwnedSemaphorePermit,
    deadline: Instant,
}

impl RecordCpu {
    pub(super) fn finish(self) -> io::Result<()> {
        before(self.deadline)
    }
}

fn before(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "record CPU original deadline expired",
        ))
    } else {
        Ok(())
    }
}

pub(super) fn cover_work(symbols: usize, alphabet: usize, capacity: usize) -> io::Result<usize> {
    capacity
        .checked_add(18)
        .and_then(|n| n.checked_mul(symbols))
        .and_then(|n| n.checked_mul(alphabet))
        .filter(|n| *n > 0 && *n <= MAX_WORK)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "record CPU work budget exceeded",
            )
        })
}

pub(super) async fn admit(deadline: Instant, work: usize) -> io::Result<RecordCpu> {
    before(deadline)?;
    if work == 0 || work > MAX_WORK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "record CPU work budget exceeded",
        ));
    }
    let owner = owner();
    let waiting = owner
        .waiting
        .try_acquire_owned()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "record CPU admission saturated"))?;
    let permit = timeout_at(deadline, owner.active.acquire_owned())
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "record CPU original deadline expired",
            )
        })?
        .map_err(|_| io::Error::other("record CPU admission closed"))?;
    drop(waiting);
    before(deadline)?;
    Ok(RecordCpu {
        _permit: permit,
        deadline,
    })
}

#[cfg(test)]
#[path = "record_cpu_test_owner.rs"]
mod test_owner;
#[cfg(test)]
#[path = "record_cpu_tests.rs"]
mod tests;
