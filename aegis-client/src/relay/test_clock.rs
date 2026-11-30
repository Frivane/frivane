//! Current-thread, real-I/O fixtures: manual Tokio time and a native watchdog.
//! A runnable keeper prevents auto-advance while the reactor awaits the kernel.
use std::time::Duration;

pub(super) struct FrozenClock(Option<tokio::task::JoinHandle<()>>);

impl FrozenClock {
    pub(super) fn new() -> Self {
        tokio::time::pause();
        Self(Some(tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        })))
    }

    pub(super) async fn finish(mut self) {
        let keeper = self.0.take().unwrap();
        keeper.abort();
        assert!(keeper.await.unwrap_err().is_cancelled());
    }
}

impl Drop for FrozenClock {
    fn drop(&mut self) {
        if let Some(keeper) = self.0.take() {
            keeper.abort();
        }
        tokio::time::resume();
    }
}

struct Watchdog {
    cancel: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        // Disconnect wakes recv_timeout, including when the fixture panics.
        self.cancel.take();
        self.thread.take().unwrap().join().unwrap();
    }
}

/// Unlike a Tokio timeout this bound also works while Tokio time is frozen.
pub(super) async fn wall_timeout<F: std::future::Future>(
    limit: Duration,
    work: F,
) -> Result<F::Output, &'static str> {
    let deadline = std::time::Instant::now() + limit;
    let (cancel, cancelled) = std::sync::mpsc::channel::<()>();
    let (expired, expiration) = tokio::sync::oneshot::channel();
    let _watchdog = Watchdog {
        cancel: Some(cancel),
        thread: Some(std::thread::spawn(move || {
            if matches!(
                cancelled
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = expired.send(());
            }
        })),
    };
    tokio::select! {
        biased;
        _ = expiration => Err("native fixture deadline elapsed"),
        result = work => {
            if std::time::Instant::now() >= deadline {
                Err("native fixture deadline elapsed")
            } else {
                Ok(result)
            }
        }
    }
}
