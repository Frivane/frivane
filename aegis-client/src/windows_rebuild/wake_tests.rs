use super::*;
use std::sync::atomic::AtomicU64;

/// A wake armed with a path that reads `path`'s current number.
fn armed() -> (Arc<PathWake>, Arc<AtomicU64>) {
    let wake = Arc::new(PathWake::new());
    let path = Arc::new(AtomicU64::new(0));
    let read = Arc::clone(&path);
    wake.arm(Arc::new(move || {
        vec![read.load(Ordering::SeqCst).to_string()]
    }));
    (wake, path)
}

/// After `after`, moves the path (when `moves`) and reports the change.
fn change_later(wake: &Arc<PathWake>, path: &Arc<AtomicU64>, after: Duration, moves: bool) {
    let (wake, path) = (Arc::clone(wake), Arc::clone(path));
    std::thread::spawn(move || {
        std::thread::sleep(after);
        if moves {
            path.fetch_add(1, Ordering::SeqCst);
        }
        wake.note();
    });
}

#[test]
fn a_path_ready_in_the_middle_of_a_wait_starts_the_next_attempt_at_once() {
    let (wake, path) = armed();
    let stop = AtomicBool::new(false);
    change_later(&wake, &path, Duration::from_millis(300), true);
    let started = Instant::now();
    assert!(wake.pause_blocking(Duration::from_secs(2), &stop));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(300) && waited < Duration::from_millis(450),
        "the attempt began {waited:?} after the wait, the change came at 300 ms"
    );
}

#[test]
fn a_change_during_the_attempt_ends_the_next_wait_after_the_minimum() {
    let (wake, path) = armed();
    path.fetch_add(1, Ordering::SeqCst);
    wake.note();
    let started = Instant::now();
    assert!(wake.pause_blocking(Duration::from_secs(1), &AtomicBool::new(false)));
    let waited = started.elapsed();
    assert!(
        waited >= MIN_GAP && waited < Duration::from_millis(300),
        "{waited:?}"
    );
}

#[test]
fn a_change_that_moves_no_relay_path_keeps_the_wait() {
    let (wake, path) = armed();
    change_later(&wake, &path, Duration::from_millis(50), false);
    change_later(&wake, &path, Duration::from_millis(150), false);
    let started = Instant::now();
    assert!(!wake.pause_blocking(Duration::from_millis(400), &AtomicBool::new(false)));
    assert!(started.elapsed() >= Duration::from_millis(400));
}

#[test]
fn outside_a_rebuild_a_wait_is_a_plain_timer() {
    let (wake, path) = armed();
    wake.disarm();
    change_later(&wake, &path, Duration::from_millis(50), true);
    let started = Instant::now();
    assert!(!wake.pause_blocking(Duration::from_millis(300), &AtomicBool::new(false)));
    assert!(started.elapsed() >= Duration::from_millis(300));
}

/// Coordinator 13 Dec: no more than one attempt per 100 ms, however often
/// the address flaps. Attempts here fail at once, as with no usable address.
#[test]
fn a_flapping_address_yields_at_most_one_attempt_per_100_ms() {
    for (changes, every) in [
        (10, Duration::from_millis(100)),
        (100, Duration::from_millis(10)),
    ] {
        let (wake, path) = armed();
        let stop = Arc::new(AtomicBool::new(false));
        let flapper = {
            let (wake, path) = (Arc::clone(&wake), Arc::clone(&path));
            std::thread::spawn(move || {
                for _ in 0..changes {
                    std::thread::sleep(every);
                    path.fetch_add(1, Ordering::SeqCst);
                    wake.note();
                }
            })
        };
        let started = Instant::now();
        let mut attempts = 0;
        while started.elapsed() < Duration::from_secs(1) {
            attempts += 1;
            wake.pause_blocking(Duration::from_secs(1), &stop);
        }
        flapper.join().unwrap();
        assert!(
            attempts <= 11,
            "{changes} changes in 1 s gave {attempts} attempts"
        );
        assert!(attempts >= 2, "{changes} changes woke no wait");
    }
}

#[test]
fn a_stop_ends_the_wait() {
    let (wake, _) = armed();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = Arc::clone(&stop);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        stopping.store(true, Ordering::Release);
    });
    let started = Instant::now();
    assert!(!wake.pause_blocking(Duration::from_secs(5), &stop));
    assert!(started.elapsed() < Duration::from_millis(400));
}

#[tokio::test]
async fn the_confirmation_pause_ends_when_the_path_moves() {
    let (wake, path) = armed();
    change_later(&wake, &path, Duration::from_millis(300), true);
    let started = Instant::now();
    assert!(wake.pause(Duration::from_secs(2)).await);
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(300) && waited < Duration::from_millis(450),
        "{waited:?}"
    );
    // Unchanged paths and no rebuild keep the whole pause.
    change_later(&wake, &path, Duration::from_millis(50), false);
    let started = Instant::now();
    assert!(!wake.pause(Duration::from_millis(300)).await);
    assert!(started.elapsed() >= Duration::from_millis(300));
    wake.disarm();
    change_later(&wake, &path, Duration::from_millis(50), true);
    let started = Instant::now();
    assert!(!wake.pause(Duration::from_millis(300)).await);
    assert!(started.elapsed() >= Duration::from_millis(300));
}
