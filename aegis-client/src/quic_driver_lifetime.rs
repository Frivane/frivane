//! Tokio runtime owned by the keystore QUIC driver.
//!
//! Quinn's timer is a Tokio sleep. Polling it after that runtime has begun
//! shutdown panics, and the panic aborts the process from `aegis-quic-driver`.
//! This runtime stays alive until the driver thread has dropped every timer.
//! The caller's runtime (the tunnel, enrollment, or a test) can then go away
//! while the connection is still open. Dropping the driver does not join it
//! on the caller's thread.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};

const DRIVER_THREAD: &str = "aegis-quic-driver";
const RUNTIME_THREAD: &str = "aegis-quic-runtime";

struct Census {
    owners: usize,
    drivers: usize,
}

struct Shared {
    census: Mutex<Census>,
    idle: Condvar,
}

pub(super) struct DriverRuntime {
    handle: tokio::runtime::Handle,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for DriverRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DriverRuntime")
    }
}

impl DriverRuntime {
    pub(super) fn start() -> io::Result<Self> {
        let shared = Arc::new(Shared {
            census: Mutex::new(Census {
                owners: 1,
                drivers: 0,
            }),
            idle: Condvar::new(),
        });
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let keeper = Arc::clone(&shared);
        if std::thread::Builder::new()
            .name(RUNTIME_THREAD.into())
            .spawn(move || keep_runtime(keeper, started_tx))
            .is_err()
        {
            release_owner(&shared);
            return Err(io::Error::other(
                "keystore QUIC runtime thread did not start",
            ));
        }
        match started_rx.recv() {
            Ok(Ok(handle)) => Ok(Self { handle, shared }),
            Ok(Err(error)) => {
                release_owner(&shared);
                Err(error)
            }
            Err(_) => {
                release_owner(&shared);
                Err(io::Error::other("keystore QUIC runtime thread stopped"))
            }
        }
    }

    pub(super) fn handle(&self) -> &tokio::runtime::Handle {
        &self.handle
    }

    pub(super) fn spawn_driver(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let shared = Arc::clone(&self.shared);
        let handle = self.handle.clone();
        if let Err(error) = std::thread::Builder::new()
            .name(DRIVER_THREAD.into())
            .spawn(move || run_driver(shared, handle, future))
        {
            tracing::error!("keystore QUIC driver thread did not start: {error}");
        }
    }
}

impl Drop for DriverRuntime {
    fn drop(&mut self) {
        release_owner(&self.shared);
    }
}

fn keep_runtime(
    shared: Arc<Shared>,
    started: std::sync::mpsc::Sender<io::Result<tokio::runtime::Handle>>,
) {
    let runtime = match build_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = started.send(Err(error));
            return;
        }
    };
    if started.send(Ok(runtime.handle().clone())).is_err() {
        return;
    }
    wait_until_idle(&shared);
    drop(runtime);
}

fn build_runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("aegis-quic-timer")
        .enable_all()
        .build()
}

fn run_driver(
    shared: Arc<Shared>,
    handle: tokio::runtime::Handle,
    future: Pin<Box<dyn Future<Output = ()> + Send>>,
) {
    begin_driver(&shared);
    let _exit = DriverExit { shared: &shared };
    let _enter = handle.enter();
    futures::executor::block_on(future);
}

fn wait_until_idle(shared: &Shared) {
    let mut census = lock_census(&shared.census);
    while census.owners > 0 || census.drivers > 0 {
        census = shared
            .idle
            .wait(census)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

fn begin_driver(shared: &Shared) {
    let mut census = lock_census(&shared.census);
    census.drivers = census.drivers.saturating_add(1);
    shared.idle.notify_all();
}

fn release_owner(shared: &Shared) {
    let mut census = lock_census(&shared.census);
    census.owners = census.owners.saturating_sub(1);
    shared.idle.notify_all();
}

struct DriverExit<'a> {
    shared: &'a Shared,
}

impl Drop for DriverExit<'_> {
    fn drop(&mut self) {
        let mut census = lock_census(&self.shared.census);
        census.drivers = census.drivers.saturating_sub(1);
        self.shared.idle.notify_all();
    }
}

fn lock_census(census: &Mutex<Census>) -> std::sync::MutexGuard<'_, Census> {
    census
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
