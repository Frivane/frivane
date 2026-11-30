use std::io;
use tokio::time::{sleep_until, Instant};

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid BIT-TRAPS public profile",
    )
}
pub(super) fn invalid_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "BIT-TRAPS frame admission refused",
    )
}
pub(super) fn timed() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "BIT-TRAPS original deadline expired",
    )
}
pub(super) async fn wait_for_public_tick(tick: Instant) {
    // A newly polled Tokio Sleep may yield/register a rounded timer even when
    // its Instant has already elapsed. The public tick already reached needs
    // no second wait; original post-wait write/session cutoffs remain below.
    if Instant::now() < tick {
        sleep_until(tick).await;
    }
}
