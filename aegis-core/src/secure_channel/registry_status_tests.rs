use super::*;

fn runtime(now: u64, ttl: u64) -> (tempfile::TempDir, RuntimeRegistry, DeviceRegistry) {
    let dir = tempfile::tempdir().unwrap();
    let snapshot = DeviceRegistry::new(now, ttl).unwrap();
    let path = dir.path().join("registry.json");
    publish_snapshot(&path, &snapshot).unwrap();
    let runtime = RuntimeRegistry::load_at(&path, now).unwrap();
    runtime.0.watching.store(true, Ordering::Release);
    (dir, runtime, snapshot)
}

/// The product wait uses the runtime clock. Advance that clock from the test,
/// and yield so a due watcher task can publish. A paused timeout does not
/// elapse unless this loop moves time.
async fn drive_paused_until(
    wait: impl std::future::Future<Output = ()>,
    step: Duration,
    bound: Duration,
) -> Duration {
    tokio::pin!(wait);
    let mut advanced = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            _ = &mut wait => return advanced,
            _ = tokio::task::yield_now() => {
                assert!(
                    advanced < bound,
                    "paused wait did not finish within {bound:?}"
                );
                let tick = step.min(bound - advanced);
                tokio::time::advance(tick).await;
                advanced += tick;
            }
        }
    }
}

fn test_device(now: u64) -> DeviceRecord {
    DeviceRecord {
        device_id: "test-a".into(),
        certificate_sha256: "11".repeat(32),
        not_after_unix_secs: now + 600,
        revoked: false,
    }
}

#[test]
fn status_comes_from_live_state_even_when_disk_contains_a_newer_policy() {
    let now = unix_now().unwrap();
    let (_dir, runtime, mut snapshot) = runtime(now, 900);
    let first = runtime.status_at(now).unwrap();
    let checked = runtime.0.state.read().unwrap().checked;
    snapshot.refresh_validity(now + 1, 900).unwrap();
    publish_snapshot(&runtime.0.path, &snapshot).unwrap();
    let status = runtime.status_at(now).unwrap();
    assert_eq!(status.generation, first.generation);
    assert_eq!(status.snapshot_sha256, first.snapshot_sha256);
    assert_eq!(runtime.0.state.read().unwrap().checked, checked);
    runtime.publish_at(Ok(snapshot.clone()), Ok(now + 1));
    let status = runtime.status_at(now + 1).unwrap();
    assert_eq!(status.generation, 2);
    assert_eq!(
        status.snapshot_sha256,
        hex::encode(registry_digest(&snapshot).unwrap())
    );
}

#[tokio::test(start_paused = true)]
async fn repeated_status_does_not_renew_watcher_staleness_or_policy_deadline() {
    let now = unix_now().unwrap();
    let (_dir, runtime, snapshot) = runtime(now, 4);
    let initial = runtime.0.state.read().unwrap().policy_deadline;
    tokio::time::advance(Duration::from_millis(2900)).await;
    assert_eq!(runtime.status_at(now).unwrap().effective_valid_for_ms, 100);
    tokio::time::advance(Duration::from_millis(100)).await;
    assert!(runtime.status_at(now).is_err());
    assert!(runtime.expiry(&[1; 32], now).is_err());
    runtime.publish_at(Ok(snapshot), Ok(now));
    assert_eq!(runtime.0.state.read().unwrap().policy_deadline, initial);
    assert_eq!(runtime.status_at(now).unwrap().policy_remaining_ms, 1000);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(runtime.status_at(now).is_err());
}

#[test]
fn status_forward_clock_observation_cannot_be_undone_by_clock_rollback() {
    let now = unix_now().unwrap();
    let (_dir, runtime, _) = runtime(now, 30);
    assert!(runtime.status_at(now + 31).is_err());
    assert!(runtime.status_at(now).is_err());
    assert!(runtime.expiry(&[1; 32], now).is_err());
}

#[test]
fn missing_watcher_and_invalid_publication_refuse_status_like_authorization() {
    let now = unix_now().unwrap();
    let (_dir, runtime, _) = runtime(now, 30);
    runtime.0.watching.store(false, Ordering::Release);
    assert!(runtime.status_at(now).is_err());
    runtime.0.watching.store(true, Ordering::Release);
    runtime.publish_at(Err(invalid("fixture unreadable")), Ok(now));
    assert!(runtime.status_at(now).is_err());
    assert!(runtime.expiry(&[1; 32], now).is_err());
}

#[test]
fn summary_contains_only_policy_identity_and_effective_validity() {
    let now = unix_now().unwrap();
    let (_dir, runtime, _) = runtime(now, 30);
    let value = serde_json::to_value(runtime.status_at(now).unwrap()).unwrap();
    let mut keys: Vec<_> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "effective_valid_for_ms",
            "expires_at_unix_secs",
            "generation",
            "issued_at_unix_secs",
            "policy_remaining_ms",
            "snapshot_sha256"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn device_policy_ack_uses_same_live_snapshot_and_does_not_extend_authorization() {
    let now = unix_now().unwrap();
    let (_dir, runtime, mut snapshot) = runtime(now, 900);
    snapshot.generation += 1;
    snapshot.devices.push(DeviceRecord {
        device_id: "test-a".into(),
        certificate_sha256: "11".repeat(32),
        not_after_unix_secs: now + 600,
        revoked: false,
    });
    runtime.publish_at(Ok(snapshot.clone()), Ok(now));
    let lease = runtime.lease([0x11; 32]).unwrap();
    let nonce = "01".repeat(32);
    let old = lease.policy_ack(&nonce).unwrap();
    let checked = runtime.0.state.read().unwrap().checked;
    snapshot.generation += 1;
    publish_snapshot(&runtime.0.path, &snapshot).unwrap();
    let still_live = lease.policy_ack(&nonce).unwrap();
    assert_eq!(still_live.generation, old.generation);
    assert_eq!(still_live.snapshot_sha256, old.snapshot_sha256);
    assert_eq!(runtime.0.state.read().unwrap().checked, checked);
    tokio::time::advance(MAX_STALENESS).await;
    assert!(lease.policy_ack(&nonce).is_err());
    runtime.publish_at(Ok(snapshot.clone()), Ok(now));
    assert_eq!(
        lease.policy_ack(&nonce).unwrap().generation,
        snapshot.generation
    );
    snapshot.generation += 1;
    snapshot.devices[0].revoked = true;
    runtime.publish_at(Ok(snapshot), Ok(now));
    assert!(lease.policy_ack(&nonce).is_err());
    assert!(AuthorizationLease::static_allowlist([0x22; 32])
        .policy_ack(&nonce)
        .is_err());
}

#[tokio::test(start_paused = true)]
async fn missed_watcher_tick_is_published_before_policy_ack_shrinks_its_window() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    // A blocking reader runs on an OS thread, not on Tokio's paused clock.
    // Keep that clock fixed while awaiting explicit reader/publication signals.
    // A yield-count budget (or advancing time per yield) races slow runners.
    async fn synchronize<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::pin!(wait);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            tokio::select! {
                biased;
                result = &mut wait => return result,
                _ = tokio::task::yield_now() => {
                    assert!(std::time::Instant::now() < deadline, "watcher synchronization stalled");
                }
            }
        }
    }
    let now = unix_now().unwrap();
    let (_dir, runtime, mut snapshot) = runtime(now, 900);
    runtime.0.watching.store(false, Ordering::Release);
    snapshot.generation += 1;
    snapshot.devices.push(test_device(now));
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    struct ReleaseReader(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for ReleaseReader {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
    }
    // Also unblock the OS thread if an assertion panics before publication.
    let release_reader = ReleaseReader(Arc::clone(&gate));
    let calls_reader = Arc::clone(&calls);
    let gate_reader = Arc::clone(&gate);
    let body = snapshot.clone();
    let mut published = runtime.0.changed.subscribe();
    let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel();
    let watcher = runtime
        .start_watcher_with_reader(move |_path| {
            if calls_reader.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(body.clone());
            }
            entered_tx.send(()).unwrap();
            let (lock, cv) = &*gate_reader;
            let mut go = lock.lock().unwrap();
            while !*go {
                go = cv.wait(go).unwrap();
            }
            Ok(body.clone())
        })
        .expect("watcher");
    synchronize(published.changed()).await.unwrap();
    let lease = runtime.lease([0x11; 32]).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let checked = runtime.0.state.read().unwrap().checked;
    // One refresh interval has elapsed and the snapshot is still inside the
    // 3s staleness cap. Yield until the watcher takes that tick; the read
    // stays unpublished until the gate opens.
    tokio::time::advance(Duration::from_millis(2_500)).await;
    synchronize(entered_rx.recv()).await.unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "watcher did not take the due tick"
    );
    assert_eq!(runtime.0.state.read().unwrap().checked, checked);
    let catch_up = runtime.catch_up_watcher();
    tokio::pin!(catch_up);
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(catch_up.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(release_reader);
    synchronize(catch_up).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_ne!(runtime.0.state.read().unwrap().checked, checked);
    let ack = lease.policy_ack(&"01".repeat(32)).unwrap();
    assert!(
        ack.effective_valid_for_ms > 2_000,
        "aged snapshot leftover {} ms",
        ack.effective_valid_for_ms
    );
    drop(watcher);
}

#[tokio::test(start_paused = true)]
async fn unpublished_watcher_does_not_extend_the_snapshot() {
    let now = unix_now().unwrap();
    let (_dir, runtime, mut snapshot) = runtime(now, 900);
    snapshot.generation += 1;
    snapshot.devices.push(test_device(now));
    runtime.publish_at(Ok(snapshot), Ok(now));
    let lease = runtime.lease([0x11; 32]).unwrap();
    let fresh = drive_paused_until(
        runtime.catch_up_watcher(),
        Duration::from_millis(10),
        Duration::from_millis(10),
    )
    .await;
    assert_eq!(fresh, Duration::ZERO);
    tokio::time::advance(Duration::from_millis(2_500)).await;
    let checked = runtime.0.state.read().unwrap().checked;
    let waited = drive_paused_until(
        runtime.catch_up_watcher(),
        Duration::from_millis(10),
        CATCH_UP_LIMIT + Duration::from_millis(40),
    )
    .await;
    assert!(waited >= CATCH_UP_LIMIT);
    assert!(waited <= CATCH_UP_LIMIT + Duration::from_millis(30));
    assert_eq!(runtime.0.state.read().unwrap().checked, checked);
    let ack = lease.policy_ack(&"01".repeat(32)).unwrap();
    assert!(
        ack.effective_valid_for_ms < 500,
        "unread snapshot advertised {} ms",
        ack.effective_valid_for_ms
    );
    tokio::time::advance(MAX_STALENESS).await;
    assert!(lease.policy_ack(&"01".repeat(32)).is_err());
}

#[tokio::test(start_paused = true)]
async fn device_policy_ack_refuses_expired_lease_even_if_new_snapshot_extends_record() {
    let now = unix_now().unwrap();
    let (_dir, runtime, mut snapshot) = runtime(now, 900);
    snapshot.generation += 1;
    snapshot.devices.push(DeviceRecord {
        device_id: "test-a".into(),
        certificate_sha256: "11".repeat(32),
        not_after_unix_secs: now + 60,
        revoked: false,
    });
    runtime.publish_at(Ok(snapshot.clone()), Ok(now));
    let lease = runtime.lease([0x11; 32]).unwrap();
    tokio::time::advance(Duration::from_secs(60)).await;
    snapshot.generation += 1;
    snapshot.devices[0].not_after_unix_secs += 100;
    runtime.publish_at(Ok(snapshot), Ok(now));
    assert!(lease.policy_ack(&"01".repeat(32)).is_err());
}
