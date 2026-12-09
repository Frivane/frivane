use super::*;
use crate::research_export::{ExportConfig, ExportRow};
use crate::traffic_privacy::{bittraps::*, netshaper::*};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

struct ResetAndFailExport(Exporter);
impl tokio::io::AsyncRead for ResetAndFailExport {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut trace = self.0.trace(ResearchWork::BitTraps).unwrap().unwrap();
        let _ = trace.record(Event::Charge {
            epoch: 0,
            slot: 0,
            charged_n: "invalid".into(),
            charged_d: "1".into(),
        });
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "original read reset",
        )))
    }
}

#[cfg_attr(not(unix), ignore = "export needs Unix 0600 files")]
#[tokio::test(start_paused = true)]
async fn shaping_failure_trace_cannot_replace_original_read_error() {
    for work in [ResearchWork::BitTraps, ResearchWork::NetShaper] {
        let dir = tempfile::tempdir().unwrap();
        let export = Exporter::open(&ExportConfig {
            path: dir.path().join("reset.jsonl"),
            works: vec![ResearchWork::BitTraps, ResearchWork::NetShaper],
            max_bytes: 65536,
        })
        .unwrap();
        let trace = export.trace(work).unwrap();
        let source = ResetAndFailExport(export);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut rng = StdRng::seed_from_u64(81);
        let mut wire = Vec::new();
        let error = if work == ResearchWork::BitTraps {
            BitTrapsSession::new(
                BitTrapsConfig::new(
                    8,
                    Duration::from_millis(10),
                    Duration::from_millis(5),
                    64,
                    vec![(8, 1), (16, 1)],
                )
                .unwrap(),
                BitTrapsMaterial::from_preprovisioned(Zeroizing::new([7; 32])),
            )
            .unwrap()
            .with_lifecycle_trace(trace)
            .send_with_rng(source, &mut wire, deadline, &mut rng)
            .await
            .err()
            .unwrap()
        } else {
            NetShaperSession::new(
                NetShaperProfile::new(
                    8,
                    Duration::from_millis(10),
                    Duration::from_secs(1),
                    Duration::from_millis(5),
                    64,
                    64,
                    8,
                    1_000_000,
                    1,
                )
                .unwrap(),
                NetShaperMaterial::from_preprovisioned(Zeroizing::new([7; 32]), [3; 8]),
            )
            .with_lifecycle_trace(trace)
            .send_with_rng(source, &mut wire, deadline, &mut rng)
            .await
            .err()
            .unwrap()
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{work:?}");
        // Keep the shaper's existing privacy-safe transport diagnostic, not
        // the sink's InvalidEvent error and not the source's private text.
        assert_eq!(
            error.to_string(),
            if work == ResearchWork::BitTraps {
                "BIT-TRAPS input read failed"
            } else {
                "NetShaper input read failed"
            }
        );
    }
}

#[cfg_attr(not(unix), ignore = "export needs Unix 0600 files")]
#[tokio::test]
async fn nested_profile_mismatch_refuses_evidence_not_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mismatch.jsonl");
    let export = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ResearchWork::BitTraps],
        max_bytes: 65536,
    })
    .unwrap();
    let result: io::Result<u8> = observe_trial(
        Some(export.clone()),
        ResearchWork::BitTraps,
        [1; 32],
        Role::Client,
        observe_trial(
            Some(export),
            ResearchWork::BitTraps,
            [2; 32],
            Role::Client,
            async { Ok(7) },
        ),
    )
    .await;
    assert_eq!(result.unwrap(), 7);
    assert!(std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<ExportRow>(l).unwrap())
        .any(|r| matches!(r.event, Event::Aborted)));
}

#[cfg_attr(not(unix), ignore = "export needs Unix 0600 files")]
#[tokio::test]
async fn failed_lifecycle_write_preserves_original_io_error() {
    let dir = tempfile::tempdir().unwrap();
    let export = Exporter::open(&ExportConfig {
        path: dir.path().join("failed.jsonl"),
        works: vec![ResearchWork::BitTraps],
        max_bytes: 65536,
    })
    .unwrap();
    let failing = export.clone();
    let result: io::Result<()> = observe_trial(
        Some(export),
        ResearchWork::BitTraps,
        [1; 32],
        Role::Client,
        async move {
            // Poison the sink during the operation, before its terminal write.
            let mut trace = failing.trace(ResearchWork::BitTraps)?.unwrap();
            let _ = trace.record(Event::Charge {
                epoch: 0,
                slot: 0,
                charged_n: "invalid".into(),
                charged_d: "1".into(),
            });
            Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "original transport error",
            ))
        },
    )
    .await;
    assert_eq!(
        result.as_ref().unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(result.unwrap_err().to_string(), "original transport error");
}

#[cfg_attr(not(unix), ignore = "export needs Unix 0600 files")]
#[tokio::test(start_paused = true)]
async fn lifecycle_linkage_preserves_full_sender_wire_and_rng_including_failure() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("linked.jsonl");
    let export = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ResearchWork::BitTraps, ResearchWork::NetShaper],
        max_bytes: 1_048_576,
    })
    .unwrap();
    for work in [ResearchWork::BitTraps, ResearchWork::NetShaper] {
        for fail in [false, true] {
            let mut results = Vec::new();
            for enabled in [false, true] {
                let mut wire = Vec::new();
                let mut rng = StdRng::seed_from_u64(81);
                let result: io::Result<()> = observe_trial(
                    enabled.then(|| export.clone()),
                    work,
                    [1; 32],
                    Role::Client,
                    observe_attempt(async {
                        let mut lifecycle = Session::begin()?;
                        let trace = lifecycle
                            .as_ref()
                            .map(|s| s.direction(Direction::Send, None))
                            .transpose()?;
                        let deadline = Instant::now()
                            + if fail {
                                Duration::ZERO
                            } else {
                                Duration::from_secs(10)
                            };
                        let result = if work == ResearchWork::BitTraps {
                            BitTrapsSession::new(
                                BitTrapsConfig::new(
                                    8,
                                    Duration::from_millis(10),
                                    Duration::from_millis(5),
                                    64,
                                    vec![(8, 1), (16, 1)],
                                )?,
                                BitTrapsMaterial::from_preprovisioned(Zeroizing::new([7; 32])),
                            )?
                            .with_lifecycle_trace(trace)
                            .send_with_rng(&b"source"[..], &mut wire, deadline, &mut rng)
                            .await
                            .map(|_| ())
                        } else {
                            NetShaperSession::new(
                                NetShaperProfile::new(
                                    8,
                                    Duration::from_millis(10),
                                    Duration::from_secs(1),
                                    Duration::from_millis(5),
                                    64,
                                    64,
                                    8,
                                    1_000_000,
                                    1,
                                )?,
                                NetShaperMaterial::from_preprovisioned(
                                    Zeroizing::new([7; 32]),
                                    [3; 8],
                                ),
                            )
                            .with_lifecycle_trace(trace)
                            .send_with_rng(&b"source"[..], &mut wire, deadline, &mut rng)
                            .await
                            .map(|_| ())
                        };
                        if let Some(s) = &mut lifecycle {
                            s.finish(result.is_ok())?;
                        }
                        result
                    }),
                )
                .await;
                assert_eq!(result.is_err(), fail);
                results.push((wire, rng.next_u64()));
            }
            assert_eq!(results[0], results[1], "work={work:?} fail={fail}");
        }
    }
    let rows: Vec<ExportRow> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        rows.iter()
            .filter(|r| matches!(r.event, Event::Failure { .. }))
            .count(),
        2
    );
    assert_eq!(
        rows.iter()
            .filter(|r| matches!(r.event, Event::Direction { .. }))
            .count(),
        4
    );
}
