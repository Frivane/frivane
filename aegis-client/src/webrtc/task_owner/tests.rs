use super::AbortOnDrop;
use std::time::Duration;
use tokio::sync::oneshot;

struct WorkerDrop(Option<oneshot::Sender<()>>);

impl Drop for WorkerDrop {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

#[tokio::test]
async fn dropping_owner_cancels_the_started_worker() {
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let worker = tokio::spawn(async move {
        let _dropped = WorkerDrop(Some(dropped_tx));
        let _ = started_tx.send(());
        std::future::pending::<()>().await;
    });
    let owner = AbortOnDrop::new(&worker);
    started_rx.await.unwrap();
    drop(owner);
    tokio::time::timeout(Duration::from_secs(2), dropped_rx)
        .await
        .expect("работник остался отделённым от владельца")
        .unwrap();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn cancelling_parent_drops_the_worker_even_without_an_explicit_join() {
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let parent = tokio::spawn(async move {
        let worker = tokio::spawn(async move {
            let _dropped = WorkerDrop(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        let _owner = AbortOnDrop::new(&worker);
        std::future::pending::<()>().await;
    });
    started_rx.await.unwrap();
    parent.abort();
    assert!(parent.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), dropped_rx)
        .await
        .expect("отмена родителя не остановила медиаработник")
        .unwrap();
}

#[tokio::test]
async fn owner_preserves_the_result_of_a_completed_worker() {
    let worker = tokio::spawn(async { Err::<(), _>("ошибка работника") });
    let owner = AbortOnDrop::new(&worker);
    assert_eq!(worker.await.unwrap(), Err("ошибка работника"));
    drop(owner);
}
