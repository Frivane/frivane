//! Menu-bar scheduling for actions and the Desktop diagnostics save.
//!
//! The save used to sit in the same FIFO as Force Stop and Disconnect, and
//! the only worker ran that FIFO. A save blocked in `sync_all` then held
//! the stop. The two lanes are separate: a save has its own waiter, and a
//! control job can be taken while that save is still writing.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaveSlot {
    Idle,
    Queued,
    Writing,
}

struct SaveState {
    slot: SaveSlot,
}

/// Control jobs (`T`) and at most one diagnostics save, woken separately.
pub struct MenuLanes<T> {
    control: Mutex<VecDeque<T>>,
    control_wake: Condvar,
    save: Mutex<SaveState>,
    save_wake: Condvar,
}

/// `next_control` either has a job or waited out an idle poll.
#[derive(Debug, PartialEq, Eq)]
pub enum Next<T> {
    Job(T),
    Idle,
}

impl<T> Default for MenuLanes<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> MenuLanes<T> {
    pub fn new() -> Self {
        Self::with_jobs([])
    }

    pub fn with_jobs(jobs: impl IntoIterator<Item = T>) -> Self {
        Self {
            control: Mutex::new(jobs.into_iter().collect()),
            control_wake: Condvar::new(),
            save: Mutex::new(SaveState {
                slot: SaveSlot::Idle,
            }),
            save_wake: Condvar::new(),
        }
    }

    fn control(&self) -> MutexGuard<'_, VecDeque<T>> {
        self.control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn save(&self) -> MutexGuard<'_, SaveState> {
        self.save
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queue a control job. `urgent` is placed at the front so a stop is
    /// not left behind a refresh that has not started. A refresh the caller
    /// marks as `duplicate` is dropped while one is already queued.
    pub fn push_control(&self, job: T, urgent: bool, duplicate: impl Fn(&T) -> bool) {
        let mut queue = self.control();
        if queue.iter().any(duplicate) {
            return;
        }
        if urgent {
            queue.push_front(job);
        } else {
            queue.push_back(job);
        }
        drop(queue);
        self.control_wake.notify_one();
    }

    /// Queue one save. A click while a save is queued or writing does not
    /// add another; the caller keeps the save that is already in progress.
    pub fn request_save(&self) -> bool {
        let mut save = self.save();
        if save.slot != SaveSlot::Idle {
            return false;
        }
        save.slot = SaveSlot::Queued;
        drop(save);
        self.save_wake.notify_one();
        true
    }

    /// Block until a save was requested, then mark it as the one write.
    pub fn begin_save(&self) {
        let mut save = self.save();
        loop {
            if save.slot == SaveSlot::Queued {
                save.slot = SaveSlot::Writing;
                return;
            }
            save = self
                .save_wake
                .wait(save)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    pub fn finish_save(&self) {
        let mut save = self.save();
        save.slot = SaveSlot::Idle;
        drop(save);
    }

    /// Take the next control job, or `Idle` when `timeout` passes with an
    /// empty queue. A save that is queued or writing is not on this queue,
    /// so Force Stop and Disconnect do not wait for the Desktop write.
    pub fn next_control(&self, timeout: Duration) -> Next<T> {
        let mut queue = self.control();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(job) = queue.pop_front() {
                return Next::Job(job);
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Next::Idle;
            }
            let (next, waited) = self
                .control_wake
                .wait_timeout(queue, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue = next;
            if waited.timed_out() && queue.is_empty() {
                return Next::Idle;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Instant;

    /// A stuck Desktop write must not hold Force Stop or Disconnect.
    const STOP_BOUND: Duration = Duration::from_millis(250);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Urgent {
        ForceStop,
        Disconnect,
    }

    #[test]
    fn a_stuck_save_does_not_delay_stop_or_disconnect() {
        for urgent in [Urgent::ForceStop, Urgent::Disconnect] {
            let lanes = Arc::new(MenuLanes::new());
            let entered = Arc::new(Barrier::new(2));
            let release = Arc::new(Barrier::new(2));
            let worker = {
                let lanes = Arc::clone(&lanes);
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                thread::spawn(move || {
                    lanes.begin_save();
                    entered.wait();
                    release.wait();
                    lanes.finish_save();
                })
            };
            assert!(lanes.request_save());
            entered.wait();
            lanes.push_control(urgent, true, |_| false);
            let started = Instant::now();
            let next = lanes.next_control(STOP_BOUND);
            let elapsed = started.elapsed();
            release.wait();
            worker.join().expect("save worker");
            assert_eq!(next, Next::Job(urgent), "{urgent:?} waited {elapsed:?}");
            assert!(
                elapsed < STOP_BOUND,
                "{urgent:?} waited {elapsed:?}, bound is {STOP_BOUND:?}"
            );
        }
    }

    #[test]
    fn a_second_save_is_refused_while_one_is_writing() {
        let lanes = Arc::new(MenuLanes::<Urgent>::new());
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let worker = {
            let lanes = Arc::clone(&lanes);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            thread::spawn(move || {
                lanes.begin_save();
                entered.wait();
                release.wait();
                lanes.finish_save();
            })
        };
        assert!(lanes.request_save());
        entered.wait();
        let again = lanes.request_save();
        release.wait();
        worker.join().expect("save worker");
        assert!(!again, "a click during the write was queued");
        assert!(
            lanes.request_save(),
            "a click after the write finished was refused"
        );
    }

    #[test]
    fn a_stop_passes_a_refresh_that_has_not_started() {
        let lanes = MenuLanes::new();
        lanes.push_control("refresh", false, |_| false);
        lanes.push_control("stop", true, |_| false);
        assert_eq!(lanes.next_control(Duration::ZERO), Next::Job("stop"));
    }
}
