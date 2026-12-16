//! The gRPC upload takes from the program only what the relay's window allows
//! (review D1, 13 Dec 2026), and still delivers every byte once the relay
//! reads. Bytes are counted where they arrive, not where they leave.
use super::pump;
use crate::relay::policy::RelaySessionProfile;
use crate::relay::RelaySessionCounters;
use bytes::Bytes;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

const CHUNK: usize = 16 * 1024;
/// h2's default stream and connection window: the test relay sends no
/// WINDOW_UPDATE, so this is all the client may have in flight.
const WINDOW: usize = 65_535;

/// Counts what the upload loop takes from the program.
struct Counted<R> {
    inner: R,
    taken: Arc<AtomicUsize>,
}

impl<R: AsyncRead + Unpin> AsyncRead for Counted<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        let read = buf.filled().len() - before;
        self.taken.fetch_add(read, Ordering::SeqCst);
        polled
    }
}

fn profile() -> RelaySessionProfile {
    RelaySessionProfile {
        write_chunk_size: CHUNK,
        inter_chunk_delay_ms: 3,
        inter_chunk_jitter_ms_window: 3,
        ..RelaySessionProfile::default()
    }
}

/// A program that writes `total` bytes and keeps its socket open.
fn program(total: usize) -> (Counted<tokio::io::DuplexStream>, Arc<AtomicUsize>) {
    let (mut app, local) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let data: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let _ = app.write_all(&data).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let taken = Arc::new(AtomicUsize::new(0));
    let counted = Counted {
        inner: local,
        taken: taken.clone(),
    };
    (counted, taken)
}

/// An h2 client stream to a relay; `read` decides whether the relay reads the
/// body. Returns the send half and the relay's count of payload bytes.
async fn relay(read: bool) -> (h2::SendStream<Bytes>, Arc<AtomicUsize>) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let received = Arc::new(AtomicUsize::new(0));
    let counted = received.clone();
    tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io).await.unwrap();
        let (req, _respond) = conn.accept().await.unwrap().unwrap();
        let mut body = req.into_body();
        tokio::spawn(async move { while conn.accept().await.is_some() {} });
        if !read {
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(body);
            return;
        }
        let mut pending = Vec::new();
        let mut expect = 0usize;
        while let Ok(Some(message)) =
            crate::relay::grpc::read_grpc_message(&mut body, &mut pending).await
        {
            for byte in &message {
                assert_eq!(*byte, (expect % 251) as u8, "byte {expect} changed");
                expect += 1;
            }
            counted.fetch_add(message.len(), Ordering::SeqCst);
        }
    });
    let (client, connection) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.unwrap();
    let request = http::Request::builder()
        .method("POST")
        .uri("https://relay.invalid/rpc.Tunnel/Open")
        .body(())
        .unwrap();
    let (_response, send) = client.send_request(request, false).unwrap();
    (send, received)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_reads_nothing_holds_the_upload_to_its_window() {
    let (mut local, taken) = program(32 << 20);
    let (mut send, received) = relay(false).await;
    let counters = RelaySessionCounters::default();
    let profile = profile();
    let pumped = tokio::time::timeout(
        Duration::from_secs(3),
        pump(&mut local, &mut send, None, &profile, &counters),
    )
    .await;
    assert!(
        pumped.is_err(),
        "the upload ended although the relay read nothing"
    );
    let taken = taken.load(Ordering::SeqCst);
    println!(
        "D1 relay window {WINDOW} B, relay reads nothing: taken from the program {taken} B, received {} B",
        received.load(Ordering::SeqCst)
    );
    assert!(
        taken <= WINDOW + CHUNK,
        "took {taken} B from the program; the window allows {WINDOW} B plus one {CHUNK} B chunk"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_reads_receives_the_whole_upload_in_order() {
    const TOTAL: usize = 4 << 20;
    let (mut app, local) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let data: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
        app.write_all(&data).await.unwrap();
        // Closing ends the upload: the loop ends the request stream.
    });
    let mut local = local;
    let (mut send, received) = relay(true).await;
    let counters = RelaySessionCounters::default();
    let profile = profile();
    tokio::time::timeout(
        Duration::from_secs(20),
        pump(&mut local, &mut send, None, &profile, &counters),
    )
    .await
    .expect("the upload stalled although the relay reads")
    .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while received.load(Ordering::SeqCst) < TOTAL && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        received.load(Ordering::SeqCst),
        TOTAL,
        "the relay did not receive every byte"
    );
}

/// Coordinator, x64-live-26: a relay that never re-opens the window ends the
/// upload within the deadline instead of holding the flow forever.
#[tokio::test(start_paused = true)]
async fn a_relay_that_reads_nothing_ends_the_upload_within_the_deadline() {
    let (mut local, _taken) = program(32 << 20);
    let (mut send, _received) = relay(false).await;
    let counters = RelaySessionCounters::default();
    let profile = profile();
    let started = tokio::time::Instant::now();
    let deadline = crate::relay::secure::send_stall::SEND_STALL;
    let pumped = tokio::time::timeout(
        deadline * 3,
        pump(&mut local, &mut send, None, &profile, &counters),
    )
    .await
    .expect("the upload must not wait forever for window");
    let error = pumped.expect_err("the relay re-opened no window");
    assert!(
        started.elapsed() <= deadline + Duration::from_secs(1),
        "ended after {:?}",
        started.elapsed()
    );
    assert!(
        format!("{error:#}").contains("no HTTP/2 window"),
        "{error:#}"
    );
}

/// A relay whose target reads `per_second` bytes a second. A 16 KiB frame
/// takes the target 16 s at 1 KB/s, longer than the deadline, before its
/// window is released. It keeps serving the
/// connection, so it answers PING. Returns the client's PING handle too.
async fn slow_relay(
    per_second: usize,
) -> (
    h2::SendStream<Bytes>,
    Arc<AtomicUsize>,
    Option<h2::PingPong>,
) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let received = Arc::new(AtomicUsize::new(0));
    let counted = received.clone();
    tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io).await.unwrap();
        let (req, _respond) = conn.accept().await.unwrap().unwrap();
        let mut body = req.into_body();
        tokio::spawn(async move { while conn.accept().await.is_some() {} });
        // The relay hands each DATA frame to the target and releases its
        // window once the target has taken all of it.
        while let Some(Ok(chunk)) = body.data().await {
            let took = Duration::from_millis((chunk.len() * 1000 / per_second) as u64);
            tokio::time::sleep(took).await;
            let _ = body.flow_control().release_capacity(chunk.len());
            counted.fetch_add(chunk.len(), Ordering::SeqCst);
        }
    });
    let (client, mut connection) = h2::client::handshake(client_io).await.unwrap();
    let ping = connection.ping_pong();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.unwrap();
    let request = http::Request::builder()
        .method("POST")
        .uri("https://relay.invalid/rpc.Tunnel/Open")
        .body(())
        .unwrap();
    let (_response, send) = client.send_request(request, false).unwrap();
    (send, received, ping)
}

/// Review r3, N2: a target reading ~1 KB/s keeps its flow. The window moves
/// one frame at a time, ~16 s apart, longer than the deadline; the relay
/// answers PING, so the upload waits. Without the PING the same upload ends.
#[tokio::test(start_paused = true)]
async fn a_target_reading_one_kilobyte_a_second_keeps_its_upload() {
    const TOTAL: usize = 96 * 1024;
    let upload = |total| {
        let (mut app, local) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            app.write_all(&vec![7u8; total]).await.unwrap();
        });
        local
    };
    let counters = RelaySessionCounters::default();
    let profile = profile();

    let (mut send, received, ping) = slow_relay(1024).await;
    let mut local = upload(TOTAL);
    let started = tokio::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(600),
        pump(&mut local, &mut send, ping, &profile, &counters),
    )
    .await
    .expect("the upload must end")
    .expect("a live relay with a slow target keeps the flow");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    while received.load(Ordering::SeqCst) < TOTAL && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // The relay counts gRPC frames, headers included.
    assert!(received.load(Ordering::SeqCst) >= TOTAL);
    println!(
        "N2 slow target 1 KB/s: {TOTAL} B in {:?} (virtual time)",
        started.elapsed()
    );

    let (mut send, _received, _ping) = slow_relay(1024).await;
    let mut local = upload(TOTAL);
    let error = tokio::time::timeout(
        Duration::from_secs(600),
        pump(&mut local, &mut send, None, &profile, &counters),
    )
    .await
    .expect("the upload must end")
    .expect_err("without asking the relay the stall ends the flow");
    assert!(
        crate::relay::secure::send_stall::observed(&error),
        "{error:#}"
    );
}
