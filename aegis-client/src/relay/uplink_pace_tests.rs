use super::super::policy::{copy_with_policy, RelaySessionProfile};
use super::UplinkPace;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHUNK: usize = 1024;
const CHUNKS: usize = 64;
const PAUSE_MS: u64 = 5;

fn profile() -> RelaySessionProfile {
    RelaySessionProfile {
        write_chunk_size: CHUNK,
        inter_chunk_delay_ms: PAUSE_MS,
        inter_chunk_jitter_ms_window: 0,
        ..RelaySessionProfile::default()
    }
}

/// Copies everything from `reader` the way the carrier loops do and returns
/// (bytes, pauses taken).
async fn upload<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> (usize, usize) {
    let profile = profile();
    let mut pace = UplinkPace::new();
    let mut buf = vec![0u8; CHUNK];
    let mut queued = None;
    let (mut bytes, mut pauses) = (0, 0);
    loop {
        let n = match queued.take() {
            Some(n) => n,
            None => reader.read(&mut buf).await.expect("read"),
        };
        if n == 0 {
            return (bytes, pauses);
        }
        bytes += n;
        queued = pace
            .after_write(&profile, reader, &mut buf)
            .await
            .expect("pace");
        if queued.is_none() {
            pauses += 1;
        }
    }
}

#[tokio::test]
async fn a_bulk_upload_pauses_only_after_its_first_chunk() {
    let (mut writer, mut reader) = tokio::io::duplex(CHUNK * CHUNKS * 2);
    writer
        .write_all(&vec![7u8; CHUNK * CHUNKS])
        .await
        .expect("queue the upload");
    drop(writer);
    let started = Instant::now();
    let (bytes, pauses) = upload(&mut reader).await;
    let elapsed = started.elapsed();
    assert_eq!(bytes, CHUNK * CHUNKS);
    assert_eq!(pauses, 1, "only the first chunk keeps its pause");
    // 64 paused chunks would take at least 320 ms.
    assert!(elapsed < Duration::from_millis(150), "{elapsed:?}");
}

#[tokio::test]
async fn interactive_writes_keep_the_profile_pause_after_each_one() {
    let (mut writer, mut reader) = tokio::io::duplex(CHUNK * 4);
    let (next_tx, mut next_rx) = tokio::sync::mpsc::channel::<()>(1);
    const WRITES: usize = 8;
    let sender = tokio::spawn(async move {
        for _ in 0..WRITES {
            writer.write_all(&[1u8; 100]).await.expect("small write");
            // The next write waits until the reader has drained this one.
            if next_rx.recv().await.is_none() {
                return;
            }
        }
    });
    let profile = profile();
    let mut pace = UplinkPace::new();
    let mut buf = vec![0u8; CHUNK];
    let started = Instant::now();
    for _ in 0..WRITES {
        let n = reader.read(&mut buf).await.expect("read");
        assert_eq!(n, 100);
        let queued = pace
            .after_write(&profile, &mut reader, &mut buf)
            .await
            .expect("pace");
        assert_eq!(queued, None, "an emptied queue pauses");
        let _ = next_tx.send(()).await;
    }
    let elapsed = started.elapsed();
    sender.await.expect("sender");
    let floor = Duration::from_millis(PAUSE_MS * WRITES as u64);
    assert!(elapsed >= floor, "{elapsed:?} < {floor:?}");
}

#[tokio::test]
async fn end_of_stream_found_ahead_ends_the_upload() {
    let (mut writer, mut reader) = tokio::io::duplex(CHUNK * 8);
    writer.write_all(&[3u8; 3 * CHUNK]).await.expect("queue");
    drop(writer);
    let (bytes, pauses) = upload(&mut reader).await;
    assert_eq!(bytes, 3 * CHUNK);
    assert_eq!(pauses, 1);
}

#[tokio::test]
async fn copy_with_policy_does_not_pause_inside_a_bulk_copy() {
    // Red on the old code: it paused after every chunk, at least 320 ms here.
    let (mut writer, mut reader) = tokio::io::duplex(CHUNK * CHUNKS * 2);
    writer
        .write_all(&vec![9u8; CHUNK * CHUNKS])
        .await
        .expect("queue the upload");
    drop(writer);
    let mut sink = tokio::io::sink();
    let started = Instant::now();
    let copied = copy_with_policy(&mut reader, &mut sink, &profile())
        .await
        .expect("copy");
    let elapsed = started.elapsed();
    assert_eq!(copied, (CHUNK * CHUNKS) as u64);
    assert!(elapsed < Duration::from_millis(150), "{elapsed:?}");
}

/// Records when each write arrives.
struct Stamps(Vec<Instant>);

impl tokio::io::AsyncWrite for Stamps {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.push(Instant::now());
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Answers Pending once after each chunk: nothing is queued after a write.
struct Interactive {
    left: usize,
    ready: bool,
}

impl tokio::io::AsyncRead for Interactive {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !std::mem::replace(&mut self.ready, false) {
            self.ready = true;
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let n = self.left.min(CHUNK).min(buf.remaining());
        buf.put_slice(&[5u8; CHUNK][..n]);
        self.left -= n;
        std::task::Poll::Ready(Ok(()))
    }
}

fn gaps_ms(stamps: &[Instant]) -> (f64, f64) {
    let mut gaps: Vec<f64> = stamps
        .windows(2)
        .map(|w| (w[1] - w[0]).as_secs_f64() * 1000.0)
        .collect();
    gaps.sort_by(f64::total_cmp);
    let median = gaps.get(gaps.len() / 2).copied().unwrap_or(0.0);
    let mean = gaps.iter().sum::<f64>() / gaps.len().max(1) as f64;
    (median, mean)
}

#[tokio::test]
async fn the_profile_pause_shapes_interactive_writes_and_not_a_bulk_copy() {
    let profile = RelaySessionProfile {
        write_chunk_size: CHUNK,
        inter_chunk_delay_ms: 2,
        inter_chunk_jitter_ms_window: 2,
        ..RelaySessionProfile::default()
    };
    let mut interactive = Interactive {
        left: CHUNK * 32,
        ready: false,
    };
    let mut stamps = Stamps(Vec::new());
    copy_with_policy(&mut interactive, &mut stamps, &profile)
        .await
        .expect("interactive copy");
    let (i_median, i_mean) = gaps_ms(&stamps.0);
    let (mut writer, mut reader) = tokio::io::duplex(CHUNK * 64 * 2);
    writer
        .write_all(&vec![6u8; CHUNK * 64])
        .await
        .expect("queue");
    drop(writer);
    let mut stamps = Stamps(Vec::new());
    copy_with_policy(&mut reader, &mut stamps, &profile)
        .await
        .expect("bulk copy");
    let (b_median, b_mean) = gaps_ms(&stamps.0);
    println!(
        "ФОРМА заказано 2 мс + дрожание 0–2: интерактив медиана {i_median:.2} среднее {i_mean:.2} мс; объём медиана {b_median:.2} среднее {b_mean:.2} мс"
    );
    // Interactive writes keep the profile: at least the 2 ms base each.
    assert!(i_median >= 2.0, "{i_median}");
    // A bulk copy writes back to back.
    assert!(b_median < 1.0, "{b_median}");
}

/// The program waits for its upload to arrive before it writes again or closes:
/// whatever the writer still holds must go out once nothing more is queued.
#[tokio::test]
async fn copy_with_policy_sends_what_the_writer_holds_before_it_waits() {
    let profile = RelaySessionProfile {
        write_chunk_size: CHUNK,
        inter_chunk_delay_ms: 0,
        inter_chunk_jitter_ms_window: 0,
        ..RelaySessionProfile::default()
    };
    let (mut program, mut reader) = tokio::io::duplex(CHUNK * 8);
    let (sink, mut target) = tokio::io::duplex(CHUNK * 8);
    // Holds up to 8 KiB until flushed, as a TLS writer holds unsent records.
    let mut writer = tokio::io::BufWriter::with_capacity(CHUNK * 8, sink);
    let copy = tokio::spawn(async move {
        let _ = copy_with_policy(&mut reader, &mut writer, &profile).await;
    });
    let upload = vec![7u8; CHUNK * 3];
    program.write_all(&upload).await.expect("upload");
    let mut arrived = vec![0u8; upload.len()];
    let read = tokio::time::timeout(Duration::from_secs(2), target.read_exact(&mut arrived)).await;
    copy.abort();
    assert!(
        read.is_ok(),
        "upload held in the writer while the program kept the stream open"
    );
    assert_eq!(arrived, upload);
}
