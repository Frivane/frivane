use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const LIMIT: Duration = Duration::from_secs(2);

fn refusal() -> anyhow::Error {
    anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        .context(TargetRefused)
}

#[test]
fn only_the_typed_refusal_counts() {
    assert!(TargetRefused::ended(&refusal()));
    assert!(TargetRefused::ended(&refusal().context("outer")));
    assert!(refusal().chain().any(|cause| cause.is::<std::io::Error>()));
    for other in [
        anyhow::anyhow!("relay refused the target"),
        std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into(),
    ] {
        assert!(!TargetRefused::ended(&other), "{other:#}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_stops_the_uplink_and_waits_for_the_downlink() {
    let (delivery, pump) = channel();
    let finished = Arc::new(AtomicBool::new(false));
    let seen = finished.clone();
    let downlink = tokio::spawn(async move {
        pump.uplink_stopped.await.expect("uplink stopped first");
        tokio::time::sleep(LIMIT / 2).await;
        seen.store(true, Ordering::SeqCst);
        pump.delivered.send(()).expect("session still waits");
    });
    let started = tokio::time::Instant::now();
    let error = delivery
        .serve(LIMIT, async { Err(refusal()) })
        .await
        .expect_err("the refusal is returned");
    assert!(TargetRefused::ended(&error));
    assert!(finished.load(Ordering::SeqCst));
    assert!(started.elapsed() < LIMIT);
    downlink.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_undelivered_refusal_is_bounded() {
    let (delivery, pump) = channel();
    let started = tokio::time::Instant::now();
    let error = delivery
        .serve(LIMIT, async { Err(refusal()) })
        .await
        .expect_err("the refusal is returned");
    assert!(TargetRefused::ended(&error));
    assert_eq!(started.elapsed(), LIMIT);
    drop(pump);
}

/// A revoked device, a failed authentication and a broken target transfer end
/// the carrier at once; nothing waits for queued bytes.
#[tokio::test(start_paused = true)]
async fn other_endings_do_not_wait() {
    for result in [
        Ok(()),
        Err(anyhow::anyhow!("device certificate revoked")),
        Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()),
    ] {
        let expected = result.is_ok();
        let (delivery, mut pump) = channel();
        let started = tokio::time::Instant::now();
        assert_eq!(
            delivery.serve(LIMIT, async { result }).await.is_ok(),
            expected
        );
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert!(pump.uplink_stopped.try_recv().is_err());
        assert!(pump.delivered.is_closed());
    }
}
