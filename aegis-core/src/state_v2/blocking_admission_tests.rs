//! Audit 19: cross-store blocking admission, cancellation custody and the
//! serialization ceiling, on the actual store flush path.
use super::*;
use std::cell::Cell;
use std::sync::mpsc;
use std::time::Duration;
use tempfile::TempDir;

const FIXTURE_BOUND: Duration = Duration::from_secs(5);

async fn dirty_store(path: PathBuf, admission: &StateBlockingAdmission) -> AsyncStateStore {
    let store = AsyncStateStore::load_with_admission(path, admission.clone())
        .await
        .unwrap();
    store
        .update(|snapshot| {
            snapshot
                .strategy_stats
                .insert("fixture-dirty".into(), Default::default());
        })
        .await;
    store
}

async fn admitted_writer(
    path: PathBuf,
    out: Vec<u8>,
    lease: tokio::sync::OwnedMutexGuard<()>,
) -> Result<tokio::sync::OwnedMutexGuard<()>, AegisError> {
    crate::state_secret::write_private_file_async(&path, out, lease).await
}

async fn until(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(FIXTURE_BOUND, async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("fixture condition");
}

#[tokio::test(flavor = "current_thread")]
async fn many_store_flushes_share_one_bounded_owner_with_cancellation_custody() {
    let dir = TempDir::new().unwrap();
    let admission = StateBlockingAdmission::new(1, 2);
    let mut stores = Vec::new();
    for index in 0..4 {
        stores.push(dirty_store(dir.path().join(format!("state-{index}.json")), &admission).await);
    }

    // Store 0 occupies the only worker inside actual serialization.
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let running_store = stores[0].clone();
    let running = tokio::spawn(async move {
        running_store
            .flush_with_preparation_observer(admitted_writer, move |phase| {
                if phase == FlushPreparationPhase::Serialize {
                    started_tx.send(()).unwrap();
                    let _ = release_rx.recv_timeout(FIXTURE_BOUND);
                }
            })
            .await
    });
    until(|| started_rx.try_recv().is_ok()).await;
    assert_eq!(admission.running(), 1);

    // Two more stores queue; neither job may start.
    let entered = Arc::new(AtomicU64::new(0));
    let mut queued = Vec::new();
    for store in &stores[1..3] {
        let store = store.clone();
        let entered = entered.clone();
        queued.push(tokio::spawn(async move {
            store
                .flush_with_preparation_observer(admitted_writer, move |_| {
                    entered.fetch_add(1, Ordering::SeqCst);
                })
                .await
        }));
    }
    until(|| admission.waiting() == 2).await;
    assert_eq!(entered.load(Ordering::SeqCst), 0);

    // Beyond the waiter bound a flush is refused and stays dirty.
    let refused = stores[3].flush().await.unwrap_err();
    assert!(
        matches!(refused, AegisError::Config(ref code) if code == "state_blocking_admission_saturated")
    );
    assert!(stores[3].is_dirty());

    // A waiter cancelled before admission spawns nothing.
    let cancelled_waiter = queued.remove(0);
    cancelled_waiter.abort();
    assert!(cancelled_waiter.await.unwrap_err().is_cancelled());
    assert_eq!(admission.waiting(), 1);
    assert_eq!(entered.load(Ordering::SeqCst), 0);

    // Cancelling the running flush cannot release its started worker or lease.
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    assert_eq!(admission.running(), 1);
    assert!(stores[0].inner.flush_lock.try_lock().is_err());
    assert_eq!(entered.load(Ordering::SeqCst), 0);

    release_tx.send(()).unwrap();
    tokio::time::timeout(FIXTURE_BOUND, queued.remove(0))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(entered.load(Ordering::SeqCst) >= 1);
    until(|| admission.running() == 0 && admission.waiting() == 0).await;

    // Revision/dirty semantics: only the completed flush is clean.
    assert!(stores[0].is_dirty());
    assert!(stores[1].is_dirty());
    assert!(!stores[2].is_dirty());
    assert!(stores[3].is_dirty());
    for store in [&stores[0], &stores[1], &stores[3]] {
        store.flush().await.unwrap();
        assert!(!store.is_dirty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_load_waiter_spawns_nothing_and_saturated_load_fails_closed() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("state.json");
    let seeded = AsyncStateStore::load(path.clone()).await.unwrap();
    seeded
        .update(|snapshot| {
            snapshot
                .strategy_stats
                .insert("seeded".into(), Default::default());
        })
        .await;
    seeded.flush().await.unwrap();

    let admission = StateBlockingAdmission::new(1, 1);
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let holder = admission.clone();
    let occupying = tokio::spawn(async move {
        holder
            .run(move || {
                let _ = release_rx.recv_timeout(FIXTURE_BOUND);
            })
            .await
    });
    until(|| admission.running() == 1).await;
    let waiting_admission = admission.clone();
    let waiting_path = path.clone();
    let waiting_load = tokio::spawn(async move {
        AsyncStateStore::load_with_admission(waiting_path, waiting_admission).await
    });
    until(|| admission.waiting() == 1).await;
    let saturated = AsyncStateStore::load_with_admission(path.clone(), admission.clone()).await;
    assert!(
        matches!(saturated, Err(AegisError::Config(ref code)) if code == "state_blocking_admission_saturated")
    );
    waiting_load.abort();
    assert!(matches!(waiting_load.await, Err(error) if error.is_cancelled()));
    assert_eq!(admission.waiting(), 0);
    release_tx.send(()).unwrap();
    occupying.await.unwrap().unwrap();
    let loaded = AsyncStateStore::load_with_admission(path, admission.clone())
        .await
        .unwrap();
    assert!(loaded
        .snapshot()
        .await
        .strategy_stats
        .contains_key("seeded"));
    assert_eq!(admission.running(), 0);
}

// Streams a long sequence without materializing it, counting what was
// actually serialized before the writer refused.
struct LazyRows {
    rows: usize,
    produced: Cell<usize>,
}

impl serde::Serialize for LazyRows {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let row = "r".repeat(1024);
        let mut seq = serializer.serialize_seq(Some(self.rows))?;
        for _ in 0..self.rows {
            self.produced.set(self.produced.get() + 1);
            seq.serialize_element(&row)?;
        }
        seq.end()
    }
}

#[test]
fn serialization_ceiling_applies_while_the_output_grows() {
    let limit = 64 * 1024;
    let rows = LazyRows {
        rows: 100_000,
        produced: Cell::new(0),
    };
    let refused = serialize_bounded(&rows, limit).unwrap_err();
    assert!(
        matches!(refused, AegisError::Config(ref code) if code == "state_snapshot_file_too_large")
    );
    assert!(
        rows.produced.get() < 100,
        "serializer stopped near the ceiling, not after {} rows",
        rows.produced.get()
    );
    let fits = LazyRows {
        rows: 50,
        produced: Cell::new(0),
    };
    let mut out = BoundedOutput {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer_pretty(&mut out, &fits).unwrap();
    assert!(out.bytes.len() <= limit);
    assert!(
        out.bytes.capacity() <= limit,
        "capacity {}",
        out.bytes.capacity()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn oversized_snapshot_flush_keeps_dirty_revision_and_previous_blob() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("state.json");
    let store = AsyncStateStore::load(path.clone()).await.unwrap();
    store
        .update(|snapshot| {
            snapshot
                .strategy_stats
                .insert("small".into(), Default::default());
        })
        .await;
    store.flush().await.unwrap();
    let previous = std::fs::read(&path).unwrap();
    store
        .update(|snapshot| {
            snapshot.strategy_stats.insert(
                "x".repeat(STATE_FILE_LIMIT as usize + 1),
                Default::default(),
            );
        })
        .await;
    let revision = store.inner.revision.load(Ordering::Relaxed);
    let refused = store.flush().await.unwrap_err();
    assert!(
        matches!(refused, AegisError::Config(ref code) if code == "state_snapshot_file_too_large")
    );
    assert!(store.is_dirty());
    assert_eq!(store.inner.revision.load(Ordering::Relaxed), revision);
    assert_eq!(std::fs::read(&path).unwrap(), previous);
    assert!(store.inner.flush_lock.try_lock().is_ok());
}
