use std::io;
use tokio::time::Instant;

pub(super) async fn checkpoint(deadline: Instant) -> io::Result<()> {
    require_before(deadline)?;
    tokio::task::yield_now().await;
    require_before(deadline)
}
pub(super) fn require_before(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(timed_out())
    } else {
        Ok(())
    }
}
pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid finite cover control contract",
    )
}
pub(super) fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unauthenticated finite cover control record",
    )
}
pub(super) fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "finite cover control original operation cutoff",
    )
}
