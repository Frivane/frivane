use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn counts(pace: &FlowPace) -> std::sync::MutexGuard<'_, Counts> {
    pace.0.as_ref().unwrap().lock().unwrap()
}

#[tokio::test]
async fn bridge_reads_and_carrier_writes_count_apart() {
    let pace = FlowPace::with(true);
    let (app, bridge_end) = tokio::io::duplex(64 * 1024);
    let (carrier_end, mut relay) = tokio::io::duplex(1024);
    let mut bridge = pace.bridge(bridge_end);
    let mut carrier = pace.carrier(carrier_end);
    let mut app = app;
    app.write_all(&[7; 4096]).await.unwrap();
    let mut chunk = [0; 4096];
    let read = bridge.read(&mut chunk).await.unwrap();
    assert_eq!(read, 4096);
    // The carrier has room for 1 KiB: the rest waits until the relay reads.
    let writer = tokio::spawn(async move {
        carrier.write_all(&chunk).await.unwrap();
        carrier.flush().await.unwrap();
        carrier
    });
    let mut sink = vec![0; 4096];
    tokio::time::sleep(Duration::from_millis(20)).await;
    relay.read_exact(&mut sink).await.unwrap();
    let carrier = writer.await.unwrap();
    let counts = counts(&pace);
    assert_eq!(counts.up, 4096);
    assert_eq!(counts.down, 0);
    assert!(
        counts.carrier_pending >= 1,
        "the carrier refused at least once"
    );
    assert!(
        counts.carrier_wait >= Duration::from_millis(10),
        "{:?}",
        counts.carrier_wait
    );
    assert_eq!(counts.bridge_full, Duration::ZERO);
    drop(counts);
    drop(carrier);
}

#[tokio::test]
async fn a_bridge_read_that_waited_counts_its_wait() {
    let pace = FlowPace::with(true);
    let (mut app, bridge_end) = tokio::io::duplex(1024);
    let mut bridge = pace.bridge(bridge_end);
    let reader = tokio::spawn(async move {
        let mut chunk = [0; 16];
        let read = bridge.read(&mut chunk).await.unwrap();
        (read, bridge)
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    app.write_all(b"late").await.unwrap();
    let (read, _bridge) = reader.await.unwrap();
    assert_eq!(read, 4);
    let counts = counts(&pace);
    assert!(
        counts.bridge_wait >= Duration::from_millis(10),
        "{:?}",
        counts.bridge_wait
    );
}

#[test]
fn a_line_names_every_count_and_only_a_second_that_moved_bytes() {
    let pace = FlowPace::with(true);
    assert_eq!(counts(&pace).line(), None);
    {
        let mut counts = counts(&pace);
        counts.up = 10;
        counts.carrier_pending = 2;
        counts.carrier_wait = Duration::from_millis(5);
    }
    let line = counts(&pace).line().unwrap();
    assert!(
        line.starts_with("pace relay flow=0 up=10 bridge_wait_ms=0 carrier_wait_ms=5 carrier_pending=2 carrier_call_ms="),
        "{line}"
    );
    assert!(line.ends_with(" down=0 bridge_full_ms=0"), "{line}");
}

#[tokio::test]
async fn without_the_record_nothing_is_counted() {
    let pace = FlowPace::with(false);
    let (mut app, bridge_end) = tokio::io::duplex(1024);
    let mut bridge = pace.bridge(bridge_end);
    app.write_all(b"data").await.unwrap();
    let mut chunk = [0; 4];
    bridge.read_exact(&mut chunk).await.unwrap();
    assert!(pace.0.is_none());
}
