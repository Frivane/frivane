use super::*;
use std::time::Instant;

#[tokio::test]
async fn a_zero_pause_returns_at_once() {
    let started = Instant::now();
    pause(Duration::ZERO).await;
    assert!(started.elapsed() < Duration::from_millis(5));
}

#[tokio::test]
async fn a_pause_waits_at_least_its_length() {
    let started = Instant::now();
    pause(Duration::from_millis(3)).await;
    assert!(started.elapsed() >= Duration::from_millis(3));
}

/// Pauses as the surface profiles order them (1–7 ms), measured on this
/// machine. Run in the Windows guests (ARM64 and x86_64) from the client test
/// binary, and on Linux and macOS (a tokio sleep there) for comparison.
/// Coordinator's criterion (13 Dec) for Windows in a VM: for each ordered
/// length the median actual pause at most 0.7 ms above it, the 95th
/// percentile at most 1.5 ms above it, and no pause ever shorter than ordered
/// (the last holds everywhere). A plain tokio sleep is measured beside it.
#[test]
fn pauses_keep_the_profile_lengths_on_this_machine() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        #[cfg(windows)]
        assert!(
            high_resolution(),
            "the high-resolution timer must be available (Windows 10 1803+)"
        );
        let mut failed = Vec::new();
        for ordered in [1u64, 2, 3, 4, 5, 7] {
            let ordered = Duration::from_millis(ordered);
            let precise = measure(ordered, 200, |d| Box::pin(pause(d))).await;
            let plain = measure(ordered, 20, |d| Box::pin(tokio::time::sleep(d))).await;
            let (median, p95) = (percentile(&precise, 50), percentile(&precise, 95));
            eprintln!(
                "ПАУЗА {} заказано={:.1} мс: таймер мин={:.2} медиана={:.2} p95={:.2} макс={:.2} (n={}); tokio::sleep медиана={:.2} p95={:.2}",
                std::env::consts::OS,
                ms(ordered),
                ms(precise[0]),
                ms(median),
                ms(p95),
                ms(*precise.last().unwrap()),
                precise.len(),
                ms(percentile(&plain, 50)),
                ms(percentile(&plain, 95)),
            );
            let early = precise[0] < ordered;
            let loose = cfg!(windows)
                && (ms(median) > ms(ordered) + 0.7 || ms(p95) > ms(ordered) + 1.5);
            if early || loose {
                failed.push(format!(
                    "{} ms: min {:.2}, median {:.2}, p95 {:.2}",
                    ms(ordered),
                    ms(precise[0]),
                    ms(median),
                    ms(p95)
                ));
            }
        }
        assert!(failed.is_empty(), "outside the criterion: {failed:?}");
    });
}

type PauseFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

async fn measure(
    ordered: Duration,
    count: usize,
    wait: impl Fn(Duration) -> PauseFuture,
) -> Vec<Duration> {
    let mut taken = Vec::with_capacity(count);
    for _ in 0..count {
        let started = Instant::now();
        wait(ordered).await;
        taken.push(started.elapsed());
    }
    taken.sort();
    taken
}

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    sorted[(sorted.len() - 1) * percent / 100]
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// Review R3 (13 Dec 2026): the mode for Windows without the high-resolution
/// timer slept 0 ms in most short pauses. Its replacement may run to the next
/// tick but never ends a pause early.
#[tokio::test]
async fn a_coarse_pause_is_never_shorter_than_ordered() {
    let mut short = Vec::new();
    for ordered in [1u64, 2, 3, 5, 7, 16] {
        let ordered = Duration::from_millis(ordered);
        for _ in 0..20 {
            let started = Instant::now();
            coarse_pause(ordered).await;
            let took = started.elapsed();
            if took < ordered {
                short.push((ordered, took));
            }
        }
    }
    assert!(short.is_empty(), "pauses shorter than ordered: {short:?}");
}
