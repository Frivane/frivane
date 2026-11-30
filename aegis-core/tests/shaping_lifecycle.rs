use aegis_core::research_export::ResearchWork;
#[cfg(feature = "research-export")]
use aegis_core::research_export::{ExportConfig, ExportRow, Exporter};
use aegis_core::shaping_lifecycle::{observe_attempt, observe_trial, Role};
use std::future::Future;

#[test]
fn lifecycle_scopes_box_large_inputs_before_their_first_poll() {
    fn large_operation() -> impl Future<Output = std::io::Result<usize>> {
        let buffer = [7u8; 64 * 1024];
        async move {
            std::future::pending::<()>().await;
            Ok(std::hint::black_box(buffer).len())
        }
    }
    assert!(std::mem::size_of_val(&large_operation()) >= 64 * 1024);
    let settings =
        aegis_core::shaping_lifecycle::observe_settings(None, Role::Client, large_operation());
    let trial = observe_trial(
        None,
        ResearchWork::BitTraps,
        [1; 32],
        Role::Client,
        large_operation(),
    );
    let attempt = observe_attempt(large_operation());
    // The guarantee applies before polling, not just after the async body has
    // moved its input into a box. Do not increase runtime/test thread stacks.
    for size in [
        std::mem::size_of_val(&settings),
        std::mem::size_of_val(&trial),
        std::mem::size_of_val(&attempt),
    ] {
        assert!(
            size < 4096,
            "lifecycle wrapper retained a {size}-byte input state"
        );
    }
}

#[tokio::test]
#[cfg(feature = "research-export")]
async fn lifecycle_retains_failed_retry_and_cancelled_attempt_without_rng() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("lifecycle.jsonl");
    let export = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ResearchWork::BitTraps],
        max_bytes: 65536,
    })
    .unwrap();
    let result: std::io::Result<()> = observe_trial(
        Some(export),
        ResearchWork::BitTraps,
        [1; 32],
        Role::Client,
        async {
            let first: std::io::Result<()> =
                observe_attempt(async { Err(std::io::Error::other("not exported")) }).await;
            assert!(first.is_err());
            let mut cancelled = Box::pin(observe_attempt(std::future::pending::<
                std::io::Result<()>,
            >()));
            std::future::poll_fn(|cx| {
                assert!(cancelled.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(cancelled);
            observe_attempt(async { Ok(()) }).await
        },
    )
    .await;
    result.unwrap();
    let rows: Vec<ExportRow> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let values: Vec<_> = rows
        .iter()
        .map(|r| serde_json::to_value(&r.event).unwrap())
        .collect();
    let retries: Vec<_> = values
        .iter()
        .filter(|v| v["kind"] == "attempt")
        .map(|v| v["retry"].as_u64().unwrap())
        .collect();
    assert_eq!(retries, vec![0, 1, 2]);
    assert_eq!(values.iter().filter(|v| v["kind"] == "aborted").count(), 1);
    assert!(values
        .iter()
        .any(|v| v["kind"] == "lifecycle_end" && v["outcome"] == "incomplete"));
    assert!(!std::fs::read_to_string(dir.path().join("lifecycle.jsonl"))
        .unwrap()
        .contains("not exported"));
}

#[tokio::test]
#[cfg(feature = "research-export")]
async fn lifecycle_reservation_links_failed_retries_without_refund() {
    use aegis_core::traffic_privacy::{
        netshaper::NetShaperProfile, privacy_budget::GaussianBudget,
    };
    use std::time::Duration;
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("budget.jsonl");
    let export = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ResearchWork::NetShaper],
        max_bytes: 65536,
    })
    .unwrap();
    let p = NetShaperProfile::new(
        1,
        Duration::from_millis(10),
        Duration::from_secs(1),
        Duration::from_millis(5),
        64,
        64,
        8,
        1000,
        1,
    )
    .unwrap();
    let budget = GaussianBudget::new(128, 1).unwrap();
    let result: std::io::Result<()> = observe_trial(
        Some(export),
        ResearchWork::NetShaper,
        p.descriptor_sha256(),
        Role::Client,
        async {
            for retry in 0..3 {
                let result: std::io::Result<()> = observe_attempt(async {
                    let reservation = budget.reserve(&p, 1, 2);
                    assert_eq!(reservation.is_ok(), retry < 2);
                    drop(reservation);
                    Err(std::io::Error::other("private failure"))
                })
                .await;
                assert!(result.is_err());
            }
            Err(std::io::Error::other("all failed"))
        },
    )
    .await;
    assert!(result.is_err());
    assert_eq!(budget.receipt().reserved_releases, 4);
    let values: Vec<serde_json::Value> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let attempts: Vec<_> = values
        .iter()
        .filter(|r| r["event"]["kind"] == "attempt")
        .map(|r| r["stream"].clone())
        .collect();
    let links: Vec<_> = values
        .iter()
        .filter(|r| r["event"]["kind"] == "reservation")
        .map(|r| r["event"]["attempt"].clone())
        .collect();
    assert_eq!(attempts, links);
    let releases: Vec<_> = values
        .iter()
        .filter(|r| r["event"]["kind"] == "budget")
        .map(|r| r["event"]["reserved_releases"].as_u64().unwrap())
        .collect();
    assert_eq!(releases, vec![2, 4, 4]);
}
