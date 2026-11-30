//! Optional QUIC ingress supervision.
//!
//! An endpoint that does not start (for example UDP already taken after a
//! reboot) or that stops on its own degrades the relay to TCP/H2 only. The
//! relay keeps serving TCP, says so in one operational line, and starts the
//! endpoint again after a growing delay that never exceeds `RetryPolicy::max`.
//! Required QUIC is not supervised: its failure still stops the relay.
use super::startup::Failure;
use crate::operational_log::OperationalLogPolicy;
use std::future::Future;
use std::time::Duration;
use tokio::sync::oneshot;

/// Delay before the first new attempt, doubled after each failed one and
/// bounded by `max`. An endpoint that served for at least `max` starts the
/// sequence again at `initial`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RetryPolicy {
    pub(crate) initial: Duration,
    pub(crate) max: Duration,
}

pub(crate) const RETRY: RetryPolicy = RetryPolicy {
    initial: Duration::from_secs(1),
    max: Duration::from_secs(60),
};

/// One endpoint attempt: it reports readiness once and stops on `shutdown`.
/// Its future must have released the endpoint's UDP socket when it returns.
pub(crate) struct Attempt {
    pub(crate) ready: oneshot::Sender<Result<(), Failure>>,
    pub(crate) shutdown: oneshot::Receiver<()>,
}

enum Degraded {
    NotStarted(Failure),
    Stopped(anyhow::Result<()>),
}

/// Run attempts until `shutdown`. The first attempt's readiness report is
/// forwarded to `first_ready`, so the relay announces readiness exactly as
/// before; every later attempt runs while TCP/H2 already serves.
pub(crate) async fn supervise<F, Fut>(
    mut start: F,
    first_ready: oneshot::Sender<Result<(), Failure>>,
    mut shutdown: oneshot::Receiver<()>,
    policy: RetryPolicy,
    log: OperationalLogPolicy,
) -> anyhow::Result<()>
where
    F: FnMut(Attempt) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let mut first_ready = Some(first_ready);
    let mut delay = policy.initial;
    loop {
        let (ready, mut report) = oneshot::channel();
        let (stop, stop_rx) = oneshot::channel();
        let attempt = start(Attempt {
            ready,
            shutdown: stop_rx,
        });
        tokio::pin!(attempt);
        let mut finished = None;
        let started = tokio::select! {
            biased;
            _ = &mut shutdown => {
                let _ = stop.send(());
                return attempt.await;
            }
            started = &mut report => started.unwrap_or_else(|_| Err(Failure::unreported())),
            result = &mut attempt => {
                finished = Some(result);
                report.try_recv().unwrap_or_else(|_| Err(Failure::unreported()))
            }
        };
        // Every attempt after the first follows a degradation.
        let retry = first_ready.is_none();
        if let Some(sender) = first_ready.take() {
            let _ = sender.send(started);
        }
        let cause = match started {
            Err(failure) => {
                if finished.is_none() {
                    // The attempt returns right after its report; it still
                    // joins its own tasks before the next bind.
                    tokio::select! {
                        biased;
                        _ = &mut shutdown => {
                            let _ = stop.send(());
                            return attempt.await;
                        }
                        _ = &mut attempt => {}
                    }
                }
                Degraded::NotStarted(failure)
            }
            Ok(()) => {
                if retry {
                    crate::operational_log::info_quic_recovered();
                }
                let serving = tokio::time::Instant::now();
                let result = match finished {
                    Some(result) => result,
                    None => tokio::select! {
                        biased;
                        _ = &mut shutdown => {
                            let _ = stop.send(());
                            return attempt.await;
                        }
                        result = &mut attempt => result,
                    },
                };
                if serving.elapsed() >= policy.max {
                    delay = policy.initial;
                }
                Degraded::Stopped(result)
            }
        };
        match &cause {
            Degraded::NotStarted(failure) => {
                crate::operational_log::warn_quic_degraded_not_started(failure, delay)
            }
            Degraded::Stopped(result) => {
                crate::operational_log::warn_quic_degraded_stopped(log, result, delay)
            }
        }
        tokio::select! {
            biased;
            _ = &mut shutdown => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
        delay = delay.saturating_mul(2).min(policy.max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::time::Instant;

    const POLICY: RetryPolicy = RetryPolicy {
        initial: Duration::from_secs(1),
        max: Duration::from_secs(4),
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Script {
        /// Report a start failure and return.
        Refuse,
        /// Report ready and serve until shutdown.
        Serve,
        /// Report ready, serve this long, then stop on its own.
        StopAfter(Duration),
    }

    #[derive(Clone, Default)]
    struct Journal(Arc<Mutex<Vec<(Instant, Script, bool)>>>);

    impl Journal {
        fn starts(&self) -> Vec<(Instant, Script, bool)> {
            self.0.lock().unwrap().clone()
        }
    }

    /// Scripted attempts; the last entry repeats. Records when each attempt
    /// started and whether it later received the supervisor's stop.
    fn scripted(
        script: Vec<Script>,
        journal: Journal,
    ) -> impl FnMut(Attempt) -> std::pin::Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>
    {
        let mut index = 0;
        move |attempt| {
            let step = script[index.min(script.len() - 1)];
            index += 1;
            let slot = {
                let mut starts = journal.0.lock().unwrap();
                starts.push((Instant::now(), step, false));
                starts.len() - 1
            };
            let journal = journal.clone();
            Box::pin(async move {
                let Attempt { ready, shutdown } = attempt;
                match step {
                    Script::Refuse => {
                        let _ = ready.send(Err(Failure::unreported()));
                        Err(anyhow::anyhow!("scripted refusal"))
                    }
                    Script::Serve => {
                        let _ = ready.send(Ok(()));
                        let _ = shutdown.await;
                        journal.0.lock().unwrap()[slot].2 = true;
                        Ok(())
                    }
                    Script::StopAfter(after) => {
                        let _ = ready.send(Ok(()));
                        tokio::select! {
                            _ = shutdown => {
                                journal.0.lock().unwrap()[slot].2 = true;
                            }
                            _ = tokio::time::sleep(after) => {}
                        }
                        Ok(())
                    }
                }
            })
        }
    }

    fn gaps(starts: &[(Instant, Script, bool)]) -> Vec<Duration> {
        starts
            .windows(2)
            .map(|pair| pair[1].0 - pair[0].0)
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_start_retries_with_a_bounded_growing_delay_until_it_serves() {
        let journal = Journal::default();
        let script = vec![
            Script::Refuse,
            Script::Refuse,
            Script::Refuse,
            Script::Refuse,
            Script::Refuse,
            Script::Serve,
        ];
        let (first_tx, first_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(supervise(
            scripted(script, journal.clone()),
            first_tx,
            stop_rx,
            POLICY,
            OperationalLogPolicy::default(),
        ));
        // The relay hears the first refusal at once and serves TCP meanwhile.
        assert!(first_rx.await.unwrap().is_err());
        tokio::time::sleep(Duration::from_secs(60)).await;
        let starts = journal.starts();
        assert_eq!(starts.len(), 6, "{starts:?}");
        assert_eq!(
            gaps(&starts),
            [1, 2, 4, 4, 4].map(Duration::from_secs),
            "delays double and never exceed the bound"
        );
        assert!(!task.is_finished());
        stop_tx.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert!(
            journal.starts()[5].2,
            "the serving endpoint received the stop"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_endpoint_that_stops_by_itself_is_started_again() {
        let journal = Journal::default();
        let script = vec![
            Script::StopAfter(Duration::from_millis(500)),
            Script::Refuse,
            Script::Serve,
        ];
        let (first_tx, first_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(supervise(
            scripted(script, journal.clone()),
            first_tx,
            stop_rx,
            POLICY,
            OperationalLogPolicy::default(),
        ));
        assert!(first_rx.await.unwrap().is_ok());
        tokio::time::sleep(Duration::from_secs(30)).await;
        let starts = journal.starts();
        assert_eq!(starts.len(), 3, "{starts:?}");
        // 0.5 s of service, then 1 s; one refusal doubles it to 2 s.
        assert_eq!(
            gaps(&starts),
            [Duration::from_millis(1500), Duration::from_secs(2)]
        );
        assert!(!task.is_finished());
        stop_tx.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert!(journal.starts()[2].2);
    }

    #[tokio::test(start_paused = true)]
    async fn long_service_restarts_the_delay_sequence() {
        let journal = Journal::default();
        let script = vec![
            Script::Refuse,
            Script::Refuse,
            Script::StopAfter(Duration::from_secs(4)),
            Script::Serve,
        ];
        let (first_tx, _first_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(supervise(
            scripted(script, journal.clone()),
            first_tx,
            stop_rx,
            POLICY,
            OperationalLogPolicy::default(),
        ));
        tokio::time::sleep(Duration::from_secs(30)).await;
        let starts = journal.starts();
        assert_eq!(starts.len(), 4, "{starts:?}");
        // 1 s, 2 s, then 4 s of service and the initial 1 s again.
        assert_eq!(gaps(&starts), [1, 2, 5].map(Duration::from_secs));
        stop_tx.send(()).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_during_the_delay_returns_without_another_attempt() {
        let journal = Journal::default();
        let (first_tx, first_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(supervise(
            scripted(vec![Script::Refuse], journal.clone()),
            first_tx,
            stop_rx,
            POLICY,
            OperationalLogPolicy::default(),
        ));
        assert!(first_rx.await.unwrap().is_err());
        tokio::time::sleep(Duration::from_millis(400)).await;
        let stopped = Instant::now();
        stop_tx.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(Instant::now(), stopped, "no delay is served after the stop");
        assert_eq!(journal.starts().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_stop_sender_also_ends_supervision() {
        let journal = Journal::default();
        let (first_tx, first_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(supervise(
            scripted(vec![Script::Serve], journal.clone()),
            first_tx,
            stop_rx,
            POLICY,
            OperationalLogPolicy::default(),
        ));
        assert!(first_rx.await.unwrap().is_ok());
        drop(stop_tx);
        task.await.unwrap().unwrap();
        assert!(
            journal.starts()[0].2,
            "the endpoint was stopped, not leaked"
        );
    }
}
