/// Build `make()`'s future in this short frame and move it to the heap.
///
/// `run_client` is polled on the process main thread, which Windows gives
/// 1 MiB (Linux and macOS 8 MiB). An unoptimized async fn keeps each future
/// it awaits inline in its own state and copies of it in its poll frame, so
/// nested startup futures multiplied into roughly 1 MiB of debug main stack.
/// Only the box pointer stays with the caller; the future runs unchanged.
/// `main_thread_startup_futures_stay_small` keeps this bounded.
#[inline(never)]
pub(crate) fn boxed_startup<F: std::future::Future>(
    make: impl FnOnce() -> F,
) -> std::pin::Pin<Box<F>> {
    Box::pin(make())
}
