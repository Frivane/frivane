//! The stop loop against a scripted service; SCM itself is covered natively.
use super::*;

/// One entry per 100 ms step; the last entry repeats.
struct Script {
    phases: Vec<Phase>,
    step: usize,
    exits_after: usize,
    requests: usize,
    refuse: usize,
    terminated_at: Option<Duration>,
}

impl Script {
    fn new(phases: &[(Phase, usize)]) -> Self {
        let phases = phases
            .iter()
            .flat_map(|(phase, count)| std::iter::repeat_n(*phase, *count))
            .collect();
        Self {
            phases,
            step: 0,
            exits_after: 0,
            requests: 0,
            refuse: 0,
            terminated_at: None,
        }
    }
}

impl Control for Script {
    fn phase(&mut self) -> io::Result<Phase> {
        if self.terminated_at.is_some() {
            return Ok(Phase::Stopped);
        }
        Ok(self.phases[self.step.min(self.phases.len() - 1)])
    }
    fn request_stop(&mut self) -> io::Result<Request> {
        self.requests += 1;
        if self.refuse > 0 {
            self.refuse -= 1;
            return Ok(Request::Refused);
        }
        Ok(Request::Delivered)
    }
    fn process_remains(&mut self) -> io::Result<bool> {
        Ok(self.terminated_at.is_none() && self.step < self.exits_after)
    }
    fn terminate(&mut self) -> io::Result<()> {
        assert!(self.terminated_at.is_none(), "terminated twice");
        self.terminated_at = Some(self.elapsed());
        Ok(())
    }
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.step as u64 * 100)
    }
    fn pause(&mut self) {
        self.step += 1;
    }
}

#[test]
fn a_failed_start_in_progress_is_waited_for_not_refused() {
    let mut script = Script::new(&[(Phase::Starting, 15), (Phase::Stopped, 1)]);
    assert!(!halt(&mut script, Patience::RETIRE).unwrap());
    assert_eq!(script.requests, 0);
    assert_eq!(script.terminated_at, None);
}

#[test]
fn a_start_that_becomes_ready_is_asked_to_stop_once() {
    let mut script = Script::new(&[
        (Phase::Starting, 5),
        (Phase::Active, 3),
        (Phase::Stopping, 4),
        (Phase::Stopped, 1),
    ]);
    assert!(!halt(&mut script, Patience::RETIRE).unwrap());
    assert_eq!(script.requests, 1);
}

#[test]
fn a_refused_request_is_repeated_and_a_restart_gets_its_own() {
    let mut script = Script::new(&[
        (Phase::Active, 3),
        (Phase::Starting, 2),
        (Phase::Active, 1),
        (Phase::Stopped, 1),
    ]);
    script.refuse = 1;
    assert!(!halt(&mut script, Patience::RETIRE).unwrap());
    assert_eq!(script.requests, 3);
}

#[test]
fn a_start_that_never_finishes_is_ended_only_for_an_explicit_decision() {
    let mut script = Script::new(&[(Phase::Starting, 1)]);
    assert!(halt(&mut script, Patience::RETIRE).unwrap());
    assert_eq!(script.terminated_at, Some(Patience::RETIRE.starting));

    let mut script = Script::new(&[(Phase::Starting, 1)]);
    let error = halt(&mut script, Patience::REPORT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(script.terminated_at, None);
}

#[test]
fn stopped_is_not_reported_before_the_process_exits() {
    let mut script = Script::new(&[(Phase::Stopped, 1)]);
    script.exits_after = 30;
    assert!(!halt(&mut script, Patience::REPORT).unwrap());
    assert_eq!(script.step, 30);

    let mut script = Script::new(&[(Phase::Stopped, 1)]);
    script.exits_after = usize::MAX;
    let error = halt(&mut script, Patience::REPORT).unwrap_err();
    assert!(error.to_string().contains("process has not exited"));
}

#[test]
fn a_hung_stop_is_ended_after_the_ordinary_wait() {
    let mut script = Script::new(&[(Phase::Active, 1), (Phase::Stopping, 1)]);
    assert!(halt(&mut script, Patience::RETIRE).unwrap());
    assert_eq!(script.terminated_at, Some(Patience::RETIRE.stopping));
    assert_eq!(script.requests, 1);
}
