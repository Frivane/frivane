use super::*;

#[tokio::test]
async fn pooled_freeze_removes_issuance_and_aborts_the_connection() {
    let state = std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING);
    let connection = tokio::spawn(std::future::pending::<()>());
    freeze(&state, &connection.abort_handle());
    assert_eq!(state.load(Ordering::Acquire), CONNECTION_FAILED);
    assert!(connection.await.unwrap_err().is_cancelled());
}

/// Both futures are already ready. Only the biased liveness branch is stable:
/// a random `select` would sometimes keep the broken pipe.
#[tokio::test]
async fn ready_freeze_wins_over_a_ready_stream_error() {
    for _ in 0..32 {
        let session = async {
            Err::<(), anyhow::Error>(anyhow::anyhow!("stream closed because of a broken pipe"))
        };
        let signal = async { CarrierSignal::SessionFreeze };
        let error = finish_with_liveness(Some(signal), session)
            .await
            .expect_err("freeze closes the session");
        assert!(format!("{error:#}").contains("session_freeze"), "{error:#}");
    }
}

struct StreamEnd {
    order: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    watch: tokio::sync::watch::Receiver<LivenessNote>,
}

impl Drop for StreamEnd {
    fn drop(&mut self) {
        assert!(
            matches!(*self.watch.borrow(), LivenessNote::Freeze),
            "stream closed before Freeze was published"
        );
        self.order
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push("stream");
    }
}

/// Current-thread scheduling is a FIFO queue. `publish_freeze` wakes the
/// subscriber and only then the connection, so Freeze is observed before the
/// aborted task is dropped.
#[tokio::test(flavor = "current_thread")]
async fn subscriber_sees_freeze_before_the_stream_error() {
    let (notes, watch) = tokio::sync::watch::channel(LivenessNote::Quiet);
    let state = std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING);
    let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let (stream_parked, stream_parked_rx) = tokio::sync::oneshot::channel();
    let stream_order = std::sync::Arc::clone(&order);
    let stream_watch = watch.clone();
    let connection = tokio::spawn(async move {
        let _guard = StreamEnd {
            order: stream_order,
            watch: stream_watch,
        };
        let _ = stream_parked.send(());
        std::future::pending::<()>().await;
    });
    let abort = connection.abort_handle();

    let (subscriber_parked, subscriber_parked_rx) = tokio::sync::oneshot::channel();
    let (freeze_seen, freeze_seen_rx) = tokio::sync::oneshot::channel();
    let subscriber_order = std::sync::Arc::clone(&order);
    let subscriber_abort = abort.clone();
    let subscriber = tokio::spawn(async move {
        let mut watch = watch;
        let _ = subscriber_parked.send(());
        watch.changed().await.expect("freeze note");
        assert!(matches!(*watch.borrow(), LivenessNote::Freeze));
        assert!(
            !subscriber_abort.is_finished(),
            "connection ended before the subscriber observed Freeze"
        );
        {
            let seen = subscriber_order
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            assert!(
                seen.is_empty(),
                "stream error was visible before Freeze: {seen:?}"
            );
        }
        subscriber_order
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push("freeze");
        let _ = freeze_seen.send(());
    });

    stream_parked_rx.await.expect("stream parked");
    subscriber_parked_rx.await.expect("subscriber parked");
    publish_freeze(&notes, &state, &abort);
    freeze_seen_rx.await.expect("subscriber observed Freeze");
    subscriber.await.expect("subscriber");
    assert!(connection.await.expect_err("aborted").is_cancelled());
    assert_eq!(state.load(Ordering::Acquire), CONNECTION_FAILED);
    assert_eq!(
        order
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_slice(),
        ["freeze", "stream"]
    );
}
