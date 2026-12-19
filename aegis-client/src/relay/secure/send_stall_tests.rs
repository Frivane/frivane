use super::super::optimistic::Post;
use super::super::{
    open_h2_stream, take_room, try_reserve, Driver, OuterSet, PooledStream, Quiet, SharedOuter,
    CONNECTION_FAILED, CONNECTION_RUNNING,
};
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::Mutex;
use tokio::io::AsyncWriteExt;

fn running_state() -> Arc<AtomicU8> {
    Arc::new(AtomicU8::new(CONNECTION_RUNNING))
}

fn poll_waiting(watch: &mut SendWatch) -> std::io::Result<()> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    watch.waiting(&mut cx)
}

/// A relay that takes the connection and every stream, answers 200, and then
/// never reads a byte of any request body: no window is ever re-opened.
async fn stalled_relay() -> (Arc<SharedOuter>, tokio::task::JoinHandle<usize>) {
    relay_that(false).await
}

/// As [`stalled_relay`]; with `frozen` the relay also stops serving the
/// connection after the first stream, so it answers no PING either.
async fn relay_that(frozen: bool) -> (Arc<SharedOuter>, tokio::task::JoinHandle<usize>) {
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let relay = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let mut held = Vec::new();
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let send = respond.send_response(response, false).unwrap();
            held.push((request, send));
            if frozen {
                // Serves the connection long enough to send the response,
                // then holds it without polling: no window, no PONG.
                let _ = tokio::time::timeout(Duration::from_millis(100), connection.accept()).await;
                tokio::time::sleep(SEND_STALL * 10).await;
                break;
            }
        }
        held.len()
    });
    let (sender, mut connection) = h2::client::handshake(client_io).await.unwrap();
    let ping = connection.ping_pong();
    let state = running_state();
    let send = ConnectionSend::new(Arc::clone(&state), None, 1);
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    send.set_abort(driver.0.abort_handle());
    let shared = Arc::new(SharedOuter {
        driver,
        sender: Mutex::new(sender),
        send,
        state,
        ping: Mutex::new(ping),
        active: Arc::new(AtomicUsize::new(0)),
        saturated: Arc::new(AtomicBool::new(false)),
        quiet: Arc::new(Mutex::new(Quiet { since: None })),
        traffic_rtt: Mutex::new(None),
        silent: Arc::new(AtomicBool::new(false)),
        liveness: Mutex::new(None),
    });
    (shared, relay)
}

fn post() -> http::Request<()> {
    http::Request::post("https://relay.test/").body(()).unwrap()
}

/// Coordinator, x64-live-26: the relay accepts the connection and stops
/// reading. The flow's upload must fail within the deadline, the connection
/// must take no new stream, and the next flow must dial instead of waiting
/// on the same connection. Before the deadline existed the write waited
/// forever.
#[tokio::test(start_paused = true)]
async fn a_relay_that_stops_reading_ends_the_connection_within_the_deadline() {
    let (shared, relay) = stalled_relay().await;
    let permit = try_reserve(&shared).expect("a fresh connection takes a stream");
    let PooledStream::Opened(opened) = open_h2_stream(&shared, post(), Post::Wait, permit).await
    else {
        panic!("the relay answered 200");
    };
    let (mut io, _driver) = *opened;
    let started = Instant::now();
    let upload = vec![0u8; 1 << 20];
    let result = tokio::time::timeout(SEND_STALL * 4, io.write_all(&upload)).await;
    let waited = started.elapsed();
    let error = result
        .expect("the upload must not wait forever for window")
        .expect_err("the relay re-opened no window");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    assert!(
        waited <= SEND_STALL + Duration::from_secs(1),
        "failed after {waited:?}"
    );
    assert_eq!(shared.state.load(Ordering::Acquire), CONNECTION_FAILED);
    assert!(try_reserve(&shared).is_none(), "no new stream on it");
    // Nothing came back either, so the HTTP/2 task was aborted: the relay
    // sees the connection close and every stream on it ends.
    let held = tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .expect("the relay sees the close")
        .unwrap();
    assert_eq!(held, 1);
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_waits_less_than_the_deadline_keeps_its_connection() {
    let state = running_state();
    let connection = ConnectionSend::new(Arc::clone(&state), None, 2);
    let mut watch = SendWatch::with_limit(Arc::clone(&connection), Duration::from_secs(5));
    poll_waiting(&mut watch).unwrap();
    tokio::time::advance(Duration::from_millis(4_900)).await;
    poll_waiting(&mut watch).unwrap();
    watch.wrote(10);
    tokio::time::advance(Duration::from_millis(4_900)).await;
    poll_waiting(&mut watch).unwrap();
    assert_eq!(state.load(Ordering::Acquire), CONNECTION_RUNNING);
}

#[tokio::test(start_paused = true)]
async fn another_stream_sending_moves_the_deadline() {
    let state = running_state();
    let connection = ConnectionSend::new(Arc::clone(&state), None, 3);
    let limit = Duration::from_secs(5);
    let mut stuck = SendWatch::with_limit(Arc::clone(&connection), limit);
    let mut busy = SendWatch::with_limit(Arc::clone(&connection), limit);
    poll_waiting(&mut stuck).unwrap();
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(3)).await;
        busy.wrote(1_000);
        poll_waiting(&mut stuck).unwrap();
    }
    assert_eq!(state.load(Ordering::Acquire), CONNECTION_RUNNING);
    tokio::time::advance(limit).await;
    let error = poll_waiting(&mut stuck).expect_err("no stream sent for the whole limit");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(state.load(Ordering::Acquire), CONNECTION_FAILED);
}

/// A connection that still receives keeps its other streams: it is only
/// closed to new ones.
#[tokio::test(start_paused = true)]
async fn a_stall_on_a_receiving_connection_fails_it_without_aborting() {
    let state = running_state();
    let last_recv = Arc::new(std::sync::Mutex::new(Instant::now()));
    let connection = ConnectionSend::new(Arc::clone(&state), Some(Arc::clone(&last_recv)), 4);
    let task = tokio::spawn(std::future::pending::<()>());
    connection.set_abort(task.abort_handle());
    let limit = Duration::from_secs(5);
    let mut watch = SendWatch::with_limit(Arc::clone(&connection), limit);
    poll_waiting(&mut watch).unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    *last_recv.lock().unwrap() = Instant::now();
    tokio::time::advance(Duration::from_secs(2)).await;
    poll_waiting(&mut watch).expect_err("the stream gives up");
    assert_eq!(state.load(Ordering::Acquire), CONNECTION_FAILED);
    tokio::task::yield_now().await;
    assert!(!task.is_finished(), "a receiving connection is not aborted");

    // The same stall with nothing received aborts it.
    let state = running_state();
    let connection = ConnectionSend::new(Arc::clone(&state), Some(last_recv), 5);
    let task = tokio::spawn(std::future::pending::<()>());
    connection.set_abort(task.abort_handle());
    let mut watch = SendWatch::with_limit(connection, limit);
    poll_waiting(&mut watch).unwrap();
    tokio::time::advance(limit).await;
    poll_waiting(&mut watch).expect_err("the stream gives up");
    assert!(task.await.unwrap_err().is_cancelled());
}

/// The relay's PING handle for a stalled stream, as in production.
fn with_pinger(shared: &Arc<SharedOuter>) {
    let weak = Arc::downgrade(shared);
    shared
        .send
        .set_pinger(Box::new(move || super::super::ping_for_stalled_send(&weak)));
}

/// Review r3, N2: a relay that is alive (it answers PING) but whose target
/// reads nothing keeps the flow; the connection only takes no new stream.
#[tokio::test(start_paused = true)]
async fn a_live_relay_with_a_slow_target_keeps_the_flow() {
    let (shared, relay) = stalled_relay().await;
    with_pinger(&shared);
    let permit = try_reserve(&shared).expect("a fresh connection takes a stream");
    let PooledStream::Opened(opened) = open_h2_stream(&shared, post(), Post::Wait, permit).await
    else {
        panic!("the relay answered 200");
    };
    let (mut io, _driver) = *opened;
    let upload = vec![0u8; 1 << 20];
    let result = tokio::time::timeout(SEND_STALL * 4, io.write_all(&upload)).await;
    assert!(
        result.is_err(),
        "the flow waits for its slow target: {result:?}"
    );
    assert_eq!(shared.state.load(Ordering::Acquire), CONNECTION_FAILED);
    assert!(try_reserve(&shared).is_none(), "new flows go elsewhere");
    // The pool hands a new flow the other connection to the same relay.
    let (other, _other_relay) = stalled_relay().await;
    let set = OuterSet {
        live: vec![Arc::clone(&shared), Arc::clone(&other)],
        inflight: None,
    };
    let (chosen, _permit) = take_room(&set).expect("the other connection has room");
    assert!(
        Arc::ptr_eq(&chosen, &other),
        "a new flow avoids the waiting connection"
    );
    assert!(
        !relay.is_finished(),
        "a live relay's connection is not aborted"
    );
}

/// Review r3, N2: a relay that answers no PING is gone; the stream ends
/// within the limit plus a third, as a stall the Brain does not learn from.
#[tokio::test(start_paused = true)]
async fn a_frozen_relay_ends_the_flow_after_an_unanswered_ping() {
    let (shared, relay) = relay_that(true).await;
    with_pinger(&shared);
    let permit = try_reserve(&shared).expect("a fresh connection takes a stream");
    let PooledStream::Opened(opened) = open_h2_stream(&shared, post(), Post::Wait, permit).await
    else {
        panic!("the relay answered 200");
    };
    let (mut io, _driver) = *opened;
    let started = Instant::now();
    let upload = vec![0u8; 1 << 20];
    let error = tokio::time::timeout(SEND_STALL * 4, io.write_all(&upload))
        .await
        .expect("the upload must not wait forever")
        .expect_err("the relay re-opened no window");
    // Coordinator 13 Dec: a silent relay ends the flow within 20 s.
    assert_eq!(SEND_STALL + SEND_STALL / 3, Duration::from_secs(20));
    assert!(
        started.elapsed() <= Duration::from_secs(20),
        "failed after {:?}",
        started.elapsed()
    );
    assert!(observed(&anyhow::Error::new(error)));
    assert_eq!(shared.state.load(Ordering::Acquire), CONNECTION_FAILED);
    drop(io);
    drop(shared);
    let _ = relay.await;
}

#[tokio::test(start_paused = true)]
async fn a_watch_waits_on_while_its_ping_is_answered_or_held_by_liveness() {
    let limit = Duration::from_secs(6);
    for (probe, answers) in [(Probe::Sent, true), (Probe::Busy, false)] {
        let state = running_state();
        let connection = ConnectionSend::new(Arc::clone(&state), None, 6);
        let pinged = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&pinged);
        let answering = Arc::downgrade(&connection);
        connection.set_pinger(Box::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            if answers {
                answering.upgrade().unwrap().answered();
            }
            probe
        }));
        let mut watch = SendWatch::with_limit(Arc::clone(&connection), limit);
        for _ in 0..5 {
            poll_waiting(&mut watch).unwrap();
            tokio::time::advance(limit).await;
        }
        poll_waiting(&mut watch).expect("an alive relay keeps the stream");
        assert_eq!(
            state.load(Ordering::Acquire),
            CONNECTION_FAILED,
            "{probe:?}"
        );
        assert!(pinged.load(Ordering::SeqCst) >= 2, "{probe:?}");
    }
    // The same wait with a PING nobody answers ends a third of the limit later.
    let state = running_state();
    let connection = ConnectionSend::new(Arc::clone(&state), None, 7);
    connection.set_pinger(Box::new(|| Probe::Sent));
    let mut watch = SendWatch::with_limit(connection, limit);
    poll_waiting(&mut watch).unwrap();
    tokio::time::advance(limit).await;
    poll_waiting(&mut watch).expect("the PING is still in flight");
    tokio::time::advance(limit / 3).await;
    let error = poll_waiting(&mut watch).expect_err("no answer");
    assert!(observed(
        &anyhow::Error::new(error).context("relay session")
    ));
}
