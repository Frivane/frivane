use super::*;
use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::{io::AsyncWrite, sync::Notify};

struct CountRng(Arc<AtomicUsize>);

impl rand::RngCore for CountRng {
    fn next_u32(&mut self) -> u32 {
        self.0.fetch_add(1, Ordering::SeqCst);
        0
    }
    fn next_u64(&mut self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst);
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fetch_add(1, Ordering::SeqCst);
        dest.fill(0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        rand::RngCore::fill_bytes(self, dest);
        Ok(())
    }
}

impl rand::CryptoRng for CountRng {}

struct PendingWriter(Arc<Notify>);

impl AsyncWrite for PendingWriter {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.0.notify_one();
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn f35_default_test_owner_is_shared_by_tasks_in_one_runtime() {
    let first = owner();
    let second = tokio::spawn(async { owner() }).await.unwrap();
    assert!(Arc::ptr_eq(&first.active, &second.active));
    assert!(Arc::ptr_eq(&first.waiting, &second.waiting));
}

#[test]
fn f35_independent_test_clocks_do_not_share_default_permits() {
    fn independent_owner() -> Owner {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async { owner() })
    }
    let a = independent_owner();
    let b = independent_owner();
    assert!(!Arc::ptr_eq(&a.active, &b.active));
    assert_eq!(a.active.available_permits(), ACTIVE);
    assert_eq!(b.waiting.available_permits(), WAITING);
}

#[tokio::test(start_paused = true)]
async fn f35_sampling_waits_for_admission_without_drawing_entropy() {
    let owner = Owner::new(1, 4);
    TEST_OWNER
        .scope(owner.clone(), async {
            let held = owner.active.clone().acquire_owned().await.unwrap();
            let draws = Arc::new(AtomicUsize::new(0));
            let mut rng = CountRng(draws.clone());
            let mut wire = Vec::new();
            let error = bit()
                .send_with_rng(
                    tokio::io::empty(),
                    &mut wire,
                    Instant::now() + Duration::from_secs(1),
                    &mut rng,
                )
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(draws.load(Ordering::SeqCst), 0);
            assert!(wire.is_empty());
            assert_eq!(owner.waiting.available_permits(), 4);
            drop(held);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn f35_receive_waits_before_even_rejecting_a_malformed_token() {
    let owner = Owner::new(1, 4);
    TEST_OWNER
        .scope(owner.clone(), async {
            let (model, material) = cover();
            let mut wire = Vec::new();
            ControlRecord::new(model, material)
                .unwrap()
                .send(b"x", &mut StdRng::seed_from_u64(1), &mut wire)
                .await
                .unwrap();
            wire[0] = 255;
            let held = owner.active.clone().acquire_owned().await.unwrap();
            let (model, material) = cover();
            let error = ControlRecord::new(model, material)
                .unwrap()
                .receive(&mut wire.as_slice())
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(owner.waiting.available_permits(), 4);
            drop(held);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn f35_another_record_encodes_while_bittraps_wire_is_stalled() {
    let owner = Owner::new(1, 4);
    TEST_OWNER
        .scope(owner.clone(), async {
            let entered = Arc::new(Notify::new());
            let mut wire = PendingWriter(entered.clone());
            let mut rng = StdRng::seed_from_u64(7);
            let mut sending = Box::pin(bit().send_with_rng(
                tokio::io::empty(),
                &mut wire,
                Instant::now() + Duration::from_secs(1),
                &mut rng,
            ));
            tokio::select! {
                _ = entered.notified() => {},
                result = &mut sending => panic!("writer did not stall: {result:?}"),
            }
            assert_eq!(owner.active.available_permits(), 1);
            let (model, material) = cover();
            let mut second = Vec::new();
            ControlRecord::new(model, material)
                .unwrap()
                .send(b"x", &mut StdRng::seed_from_u64(1), &mut second)
                .await
                .unwrap();
            assert!(!second.is_empty());
            drop(sending);
            assert_eq!(owner.active.available_permits(), 1);
            assert_eq!(owner.waiting.available_permits(), 4);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn f35_bittraps_receive_releases_cpu_before_stalled_application_write() {
    let owner = Owner::new(1, 4);
    TEST_OWNER
        .scope(owner.clone(), async {
            let mut wire = Vec::new();
            bit()
                .send(
                    &b"x"[..],
                    &mut wire,
                    Instant::now() + Duration::from_secs(1),
                )
                .await
                .unwrap();
            let entered = Arc::new(Notify::new());
            let mut output = PendingWriter(entered.clone());
            let mut receiving = Box::pin(bit().receive_into(
                wire.as_slice(),
                &mut output,
                Instant::now() + Duration::from_secs(1),
            ));
            tokio::select! {
                _ = entered.notified() => {},
                result = &mut receiving => panic!("application did not stall: {result:?}"),
            }
            let next = admit(Instant::now() + Duration::from_millis(1), 1)
                .await
                .unwrap();
            next.finish().unwrap();
            drop(receiving);
            assert_eq!(owner.active.available_permits(), 1);
            assert_eq!(owner.waiting.available_permits(), 4);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn f35_real_cover_entries_fill_128_waiters_and_release_them_on_cancellation() {
    let owner = Owner::new(ACTIVE, WAITING);
    TEST_OWNER
        .scope(owner.clone(), async {
            let held = owner
                .active
                .clone()
                .acquire_many_owned(ACTIVE as u32)
                .await
                .unwrap();
            let mut pending: Vec<_> = (0..WAITING)
                .map(|_| {
                    Box::pin(async {
                        let (model, material) = cover();
                        ControlRecord::new(model, material)
                            .unwrap()
                            .send(b"x", &mut StdRng::seed_from_u64(1), &mut Vec::new())
                            .await
                    })
                })
                .collect();
            std::future::poll_fn(|cx| {
                for record in &mut pending {
                    assert!(record.as_mut().poll(cx).is_pending());
                }
                Poll::Ready(())
            })
            .await;
            assert_eq!(owner.waiting.available_permits(), 0);
            let (model, material) = cover();
            let error = ControlRecord::new(model, material)
                .unwrap()
                .send(b"x", &mut StdRng::seed_from_u64(1), &mut Vec::new())
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            drop(pending);
            assert_eq!(owner.waiting.available_permits(), WAITING);
            drop(held);
            assert_eq!(owner.active.available_permits(), ACTIVE);
        })
        .await;
}
