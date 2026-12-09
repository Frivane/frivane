use super::*;
use crate::secure_channel::*;
#[path = "poisson_control_test_fixture.rs"]
mod fixture;
use fixture::*;

async fn startup_guard_owner(end: Instant) -> (OwnedSender, timing::Observer, UdpSocket) {
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let application = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    source
        .connect(application.local_addr().unwrap())
        .await
        .unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sink.connect(peer.local_addr().unwrap()).await.unwrap();
    peer.connect(sink.local_addr().unwrap()).await.unwrap();
    let mut sender = Sender::new(source, sink).unwrap();
    let observer = timing::Observer::default();
    sender.observe(observer.clone());
    let prepared = Prepared::new(settings(), Zeroizing::new([5; 32]), end).unwrap();
    let words = prepared.encode(b"x").unwrap();
    let start = Instant::now() + Duration::from_millis(200);
    let owner = OwnedSender::spawn_timing_cancelled_at_start(sender, &prepared, &words, start, end)
        .unwrap();
    (owner, observer, peer)
}

#[tokio::test]
async fn sdk_ready_failure_preserves_actual_prepare_error_and_observes_same_actor_join() {
    let end = Instant::now() + Duration::from_secs(10);
    let (owner, observer, peer) = startup_guard_owner(end).await;
    let callbacks = std::sync::atomic::AtomicUsize::new(0);
    let error = ready_owner(owner, end, || {
        callbacks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    })
    .await
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<timing::Phase>()
            .unwrap()
            .0,
        "owned_release_cancelled"
    );
    assert_eq!(callbacks.load(std::sync::atomic::Ordering::SeqCst), 0);
    let observed = observer.snapshot();
    assert!(observed.release_thread_started);
    assert!(observed.release_thread_terminal);
    assert!(observed.release_thread_joined);
    assert_eq!(observed.accepted_packets, 0);
    assert_eq!(observed.sent_packets, 0);
    assert_eq!(observed.native_recv_attempts, 0);
    assert_eq!(observed.native_send_attempts, 0);
    assert_eq!(
        peer.try_recv(&mut [0; 32]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test(start_paused = true)]
async fn sdk_ready_failure_expired_end_never_renews_or_invents_join() {
    let original_end = Instant::now() + Duration::from_secs(10);
    let (owner, observer, peer) = startup_guard_owner(original_end).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let callbacks = std::sync::atomic::AtomicUsize::new(0);
    let error = ready_owner(owner, original_end, || {
        callbacks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    })
    .await
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(callbacks.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!observer.snapshot().release_thread_joined);
    assert_eq!(observer.snapshot().sent_packets, 0);
    assert_eq!(
        peer.try_recv(&mut [0; 32]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn fixed_public_metadata_does_not_carry_record_or_word_and_rejects_count() {
    let p = profile().await;
    let mut cs: Vec<_> = (0..p.timing.blocks() + 2)
        .map(|slot| Checkpoint {
            ordinal: slot as u16,
            hashes: vec![],
        })
        .collect();
    let a = metadata(&p, &cs).unwrap();
    cs[1].hashes.push([5; 32]);
    let b = metadata(&p, &cs).unwrap();
    assert_eq!(a.len(), b.len());
    assert_eq!(a.len(), p.metadata_size().unwrap());
    assert_eq!(parse_metadata(&p, &b).unwrap()[1].hashes.len(), 1);
    let mut wrong = b.to_vec();
    wrong[10..12].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(parse_metadata(&p, &wrong).is_err());
    let value = serde_json::to_value(&p).unwrap();
    let mut unknown = value;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("legitimate".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<Profile>(unknown).is_err());
}
#[tokio::test]
async fn actual_tls_mismatched_profile_refuses_before_udp_or_hint() {
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let p = profile().await;
    let mut other = p.clone();
    other.resource_sha256 = [2; 32];
    let (a, b) = tokio::io::duplex(4096);
    let origin = Instant::now();
    let end = origin + Duration::from_secs(3);
    let (sent, received) = tokio::join!(
        send_once(&client, &None, a, p, Zeroizing::new(vec![7]), origin, end),
        receive_once(&server, &None, b, other, origin, end)
    );
    assert!(sent.is_err());
    let failure = received.err().unwrap();
    assert_eq!(failure.phase, "paired_admission");
    assert_eq!(failure.confirmed_prefix.delivered_packets, 0);
    assert!(!failure.confirmed_prefix.collector_started);
}
#[tokio::test]
async fn actual_tls_horizon_drift_refusal_starts_no_release_or_collector_and_exposes_no_hint() {
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let mut p = profile().await;
    p.clock_drift = Some(timing::ClockDriftPolicy {
        max_relative_rate_ppb: 1_000_000_000,
    });
    let (a, b) = tokio::io::duplex(4096);
    let origin = Instant::now();
    let end = origin + Duration::from_secs(10);
    let callbacks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ready_count = callbacks.clone();
    let (sent, received) = tokio::join!(
        send_once_with_ready(
            &client,
            &None,
            a,
            p.clone(),
            Zeroizing::new(vec![7]),
            ApplicationControl {
                origin,
                end,
                ready: Some(Box::new(move |_| {
                    ready_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })),
            }
        ),
        receive_once(&server, &None, b, p.clone(), origin, end)
    );
    let sent = sent.unwrap_err();
    let received = received.err().unwrap();
    assert_eq!(sent.phase, "clock_drift_budget");
    assert_eq!(received.phase, "clock_drift_budget");
    assert_eq!(callbacks.load(std::sync::atomic::Ordering::SeqCst), 0);
    for failure in [sent, received] {
        assert_eq!(failure.confirmed_prefix.sent_packets, 0);
        assert_eq!(failure.confirmed_prefix.delivered_packets, 0);
        assert!(!failure.confirmed_prefix.release_thread_started);
        assert!(!failure.confirmed_prefix.collector_started);
        assert!(!failure.accepted_delivery_complete);
    }
    for address in [
        p.sender_application_bind,
        p.sender_packet_bind,
        p.receiver_packet_bind,
        p.receiver_application_bind,
    ] {
        let _unbound = UdpSocket::bind(address).await.unwrap();
    }
}
#[tokio::test]
async fn actual_certificate_refusal_preserves_safe_failed_prefix() {
    let mut f = fixture();
    f.server.allowed_client_sha256 = vec!["00".repeat(32)];
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let p = profile().await;
    let application = UdpSocket::bind(p.sender_application_peer).await.unwrap();
    application
        .connect(p.sender_application_bind)
        .await
        .unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (a, b) = tokio::io::duplex(4096);
    let origin = Instant::now();
    let end = origin + Duration::from_secs(3);
    let mut producer = OwnedTask(Some(tokio::spawn(application_source(
        application,
        ready_rx,
        end,
    ))));
    let (sent, received) = tokio::join!(
        send_once_with_ready(
            &client,
            &None,
            a,
            p.clone(),
            Zeroizing::new(vec![7]),
            ApplicationControl {
                origin,
                end,
                ready: Some(Box::new(move |ready| {
                    ready_tx.send(ready).ok();
                })),
            }
        ),
        receive_once(&server, &None, b, p.clone(), origin, end)
    );
    let sent = sent.err().unwrap();
    assert!(!sent.confirmed_prefix.collector_started);
    assert_eq!(sent.confirmed_prefix.sent_packets, 0);
    assert_eq!(
        producer.finish(end).await,
        (0, Some(io::ErrorKind::BrokenPipe))
    );
    // The failed producer is joined and owns no lingering application socket.
    let _released = UdpSocket::bind(p.sender_application_peer).await.unwrap();
    let failure = received.err().unwrap();
    assert_eq!(failure.error_kind, "PermissionDenied");
    assert!(!failure.accepted_delivery_complete);
    assert_eq!(failure.confirmed_prefix.delivered_packets, 0);
}
#[tokio::test]
async fn original_deadline_stalled_peer_and_no_new_socket_work() {
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let p = profile().await;
    let (a, _held) = tokio::io::duplex(8);
    let origin = Instant::now();
    let end = origin + Duration::from_millis(20);
    let failure = send_once(&client, &None, a, p, Zeroizing::new(vec![7]), origin, end)
        .await
        .err()
        .unwrap();
    assert_eq!(failure.error_kind, "TimedOut");
    assert!(!failure.confirmed_prefix.collector_started);
    assert_eq!(failure.confirmed_prefix.sent_packets, 0);
}
// Reach the real authenticated ARMED state without a release worker or a
// fabricated timing source. Each run derives the genuine TLS exporter book.
async fn armed_receiver_refusal(malformed_metadata: bool) -> (Failure, Profile) {
    armed_receiver_refusal_case(malformed_metadata, false).await
}

async fn armed_receiver_refusal_case(
    malformed_metadata: bool,
    early_packet: bool,
) -> (Failure, Profile) {
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let p = profile().await;
    let (a, b) = tokio::io::duplex(4096);
    let origin = Instant::now();
    let end = origin + Duration::from_secs(10);
    let peer = async {
        let mut stream = client.connect(a).await.unwrap();
        let descriptor = p.descriptor().unwrap();
        stream.write_all(ADMISSION).await.unwrap();
        stream.write_all(&descriptor).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), ACCEPT);
        let seed = stream
            .get_ref()
            .1
            .export_keying_material(Zeroizing::new([0; 32]), EXPORTER_LABEL, Some(&descriptor))
            .unwrap();
        let book = Prepared::new(p.timing.clone(), seed, end).unwrap();
        stream.write_all(&book.digest()).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), ACCEPT);
        for _ in 0..CLOCK_SYNC_ROUNDS {
            stream.write_u64(elapsed(origin).unwrap()).await.unwrap();
            stream.flush().await.unwrap();
            let _b1 = stream.read_u64().await.unwrap();
            let _b2 = stream.read_u64().await.unwrap();
        }
        let start = elapsed(origin).unwrap() + 200_000_000;
        stream.write_u64(start).await.unwrap();
        stream.write_u64(start).await.unwrap();
        stream.write_u64(0).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), ARMED);
        if early_packet {
            // The authenticated peer supplies a real packet before the agreed
            // origin and then withholds metadata. The collector's original
            // clock refusal must terminate the exchange, not a later TLS EOF.
            let packet = UdpSocket::bind(p.sender_packet_bind).await.unwrap();
            packet
                .send_to(b"early original", p.receiver_packet_bind)
                .await
                .unwrap();
            assert!(stream.read_u8().await.is_err());
            return;
        }
        if malformed_metadata {
            // Authenticated bytes, original fixed public size, wrong header.
            stream
                .write_all(&vec![0; p.metadata_size().unwrap()])
                .await
                .unwrap();
            stream.flush().await.unwrap();
        }
        stream.shutdown().await.unwrap();
    };
    let (_, received) = timeout_at(end, async {
        tokio::join!(
            peer,
            receive_once(&server, &None, b, p.clone(), origin, end)
        )
    })
    .await
    .unwrap();
    (received.err().expect("original peer refusal"), p)
}

async fn assert_failed_collector_retired(failure: &Failure, p: &Profile) {
    assert!(!failure.accepted_delivery_complete);
    assert!(failure.confirmed_prefix.collector_started);
    assert!(failure.confirmed_prefix.collector_abort_requested);
    assert!(failure.confirmed_prefix.collector_joined);
    assert_eq!(failure.confirmed_prefix.delivered_packets, 0);
    // Successful abort request alone cannot satisfy either actual bind.
    let _packet = UdpSocket::bind(p.receiver_packet_bind).await.unwrap();
    let _application = UdpSocket::bind(p.receiver_application_bind).await.unwrap();
}

#[tokio::test]
async fn actual_armed_tls_eof_preserves_error_and_joins_failed_collector() {
    let (failure, p) = armed_receiver_refusal(false).await;
    assert_eq!(failure.phase, "external_io");
    assert_eq!(failure.error_kind, "UnexpectedEof");
    assert_failed_collector_retired(&failure, &p).await;
}

#[tokio::test]
async fn actual_armed_bad_metadata_preserves_error_and_joins_failed_collector() {
    let (failure, p) = armed_receiver_refusal(true).await;
    assert_eq!(failure.phase, "metadata_frame");
    assert_eq!(failure.error_kind, "InvalidData");
    assert_failed_collector_retired(&failure, &p).await;
}

#[tokio::test]
async fn actual_armed_early_packet_without_metadata_preserves_collector_clock_refusal() {
    let (failure, p) = armed_receiver_refusal_case(false, true).await;
    assert_eq!(failure.phase, "clock_before_origin");
    assert_eq!(failure.error_kind, "InvalidData");
    assert_failed_collector_retired(&failure, &p).await;
}

#[tokio::test(start_paused = true)]
async fn application_sink_survives_protocol_deadline_until_owned_shutdown() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = sink.local_addr().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let end = Instant::now() + Duration::from_millis(10);
    let mut consumer = OwnedTask(Some(tokio::spawn(application_sink(
        sink,
        done_rx,
        Default::default(),
        Default::default(),
    ))));
    tokio::task::yield_now().await;
    // Deterministically model a coordinator rescheduled only after the original
    // operation timed out, as happens under parallel crate CPU load.
    tokio::time::advance(Duration::from_millis(11)).await;
    tokio::task::yield_now().await;
    done_tx.send(()).ok();
    assert!(consumer
        .finish(end + Duration::from_secs(1))
        .await
        .is_empty());
    let _released = UdpSocket::bind(address).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cooperative_source_readiness_deadline_has_no_input_and_releases_socket() {
    let application = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = application.local_addr().unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let end = Instant::now() + Duration::from_millis(10);
    assert_eq!(
        application_source(application, ready_rx, end).await,
        (0, Some(io::ErrorKind::TimedOut))
    );
    assert!(ready_tx.is_closed());
    let _released = UdpSocket::bind(address).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cooperative_source_closed_window_never_emits_the_first_tick() {
    let application = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let start = Instant::now();
    ready_tx
        .send(ApplicationReady {
            start,
            covers_until: start,
        })
        .ok()
        .unwrap();
    assert_eq!(
        application_source(application, ready_rx, start + Duration::from_secs(1)).await,
        (0, None)
    );
}
async fn scripted_clock_rounds(
    samples: [(u64, u64, u64, u64); CLOCK_SYNC_ROUNDS],
) -> (io::Result<(u64, i128)>, usize) {
    let (mut sender, mut peer) = tokio::io::duplex(128);
    let mut clock_call = 0;
    let sender = async {
        sender_clock_sync(
            &mut sender,
            || {
                let value = if clock_call % 2 == 0 {
                    samples[clock_call / 2].0
                } else {
                    samples[clock_call / 2].3
                };
                clock_call += 1;
                Ok(value)
            },
            10_000_000,
        )
        .await
    };
    let peer = async {
        let mut rounds = 0;
        for (t0, b1, b2, _) in samples {
            assert_eq!(peer.read_u64().await.unwrap(), t0);
            peer.write_u64(b1).await.unwrap();
            peer.write_u64(b2).await.unwrap();
            peer.flush().await.unwrap();
            rounds += 1;
        }
        rounds
    };
    tokio::join!(sender, peer)
}

#[test]
fn clock_drift_exceeding_original_budget_refuses_without_hint() {
    let policy = timing::ClockDriftPolicy {
        max_relative_rate_ppb: 100_000,
    };
    let hint_attempts = std::cell::Cell::new(0);
    let result = timing::ClockDriftBudget::admit(900_001, 1_000_000, 1_000_000_000, policy)
        .and_then(|clock| {
            hint_attempts.set(hint_attempts.get() + 1);
            clock.check_at(1_000_000_000)
        });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(hint_attempts.get(), 0);
    let budget =
        timing::ClockDriftBudget::admit(900_000, 1_000_000, 1_000_000_000, policy).unwrap();
    assert!(budget.check_at(1_000_000_000).is_ok());
    assert!(budget.check_at(1_000_000_001).is_err());
    let receipt = budget.receipt();
    assert_eq!(receipt.decoder_uncertainty_ns, 1_000_000);
    assert_eq!(receipt.reserved_drift_ns, 100_000);
    assert!(!receipt.physical_rate_bound_verified);
    assert!(budget.check_observed_drift(100_000).is_ok());
    assert!(budget.check_observed_drift(-100_000).is_ok());
    for drift in [100_001, -100_001] {
        assert!(budget.check_observed_drift(drift).is_err());
    }
}

#[tokio::test]
async fn horizon_clock_budget_requires_explicit_policy_without_changing_timing_law() {
    let mut p = profile().await;
    let original_timing = p.timing.clone();
    let descriptor = p.timing.descriptor().unwrap();
    let origin = Instant::now();
    let final_at = origin
        + p.timing.horizon()
        + Duration::from_millis(u64::from(p.timing.drain_ms + p.timing.finalize_ms));
    let budget = horizon_clock_budget(&p, 0, origin, final_at).unwrap();
    assert!(budget.receipt().reserved_drift_ns > 0);
    let profile_descriptor = p.descriptor().unwrap();
    p.clock_drift = Some(timing::ClockDriftPolicy {
        max_relative_rate_ppb: 1_000_000_000,
    });
    assert!(horizon_clock_budget(&p, 0, origin, final_at).is_err());
    assert_ne!(p.descriptor().unwrap(), profile_descriptor);
    assert_eq!(p.timing, original_timing);
    assert_eq!(p.timing.descriptor().unwrap(), descriptor);
    p.clock_drift = None;
    assert!(preflight(&p, &None, origin, origin + Duration::from_secs(60)).is_err());
    assert!(horizon_clock_budget(&p, 0, origin, final_at).is_err());
    // Policy cannot silently assert that physical clocks have zero drift.
    assert!(timing::ClockDriftPolicy {
        max_relative_rate_ppb: 0
    }
    .validate()
    .is_err());
}

#[tokio::test]
async fn clock_sync_runs_all_five_rounds_after_slow_first_and_keeps_cap() {
    let samples = [
        (0, 2_000_000, 2_000_000, 30_000_000),
        (40_000_000, 41_000_000, 41_000_000, 42_000_000),
        (50_000_000, 53_000_000, 53_000_000, 76_000_000),
        (80_000_000, 83_000_000, 83_000_000, 104_000_000),
        (110_000_000, 113_000_000, 113_000_000, 130_000_000),
    ];
    let (selected, rounds) = scripted_clock_rounds(samples).await;
    assert_eq!(rounds, CLOCK_SYNC_ROUNDS);
    assert_eq!(selected.unwrap(), (1_000_000, 0));
    let all_bad = [
        samples[0],
        (40_000_000, 41_000_000, 41_000_000, 70_000_000),
        (80_000_000, 83_000_000, 83_000_000, 106_000_000),
        (110_000_000, 113_000_000, 113_000_000, 134_000_000),
        (140_000_000, 143_000_000, 143_000_000, 162_000_000),
    ];
    let (failure, rounds) = scripted_clock_rounds(all_bad).await;
    assert_eq!(rounds, CLOCK_SYNC_ROUNDS);
    assert_eq!(failure.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn clock_sync_observed_drift_exceeding_original_budget_refuses_without_hint() {
    for drift in [-30_000_000i128, 30_000_000] {
        let samples = std::array::from_fn(|round| {
            let local = (round as u64 + 1) * 100_000_000;
            let remote = if round == 0 {
                local
            } else {
                (i128::from(local) + drift) as u64
            };
            (local, remote, remote, local)
        });
        let (result, rounds) = scripted_clock_rounds(samples).await;
        assert_eq!(rounds, CLOCK_SYNC_ROUNDS);
        let hints = std::cell::Cell::new(0);
        let result = result.inspect(|_| {
            hints.set(hints.get() + 1);
        });
        assert!(
            result.is_err(),
            "a tight first round must not hide contradictory later clock evidence"
        );
        assert_eq!(hints.get(), 0);
    }
}

#[test]
fn malformed_clock_samples_refuse() {
    for (t0, b1, b2, t3) in [(5, 1, 2, 4), (0, 4, 3, 5), (0, 1, 9, 3)] {
        let failure = clock_sample(t0, b1, b2, t3).err().unwrap();
        assert_eq!(failure.kind(), io::ErrorKind::InvalidData);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn actual_authorized_pending_control_lease_revocation_releases_only_its_owner() {
    use crate::secure_channel::registry::{
        publish_snapshot, unix_now, DeviceRecord, DeviceRegistry,
    };
    let mut f = fixture();
    let now = unix_now().unwrap();
    let path = f._dir.path().join("registry.json");
    let mut registry = DeviceRegistry::new(now, 60).unwrap();
    registry.devices.push(DeviceRecord {
        device_id: "poisson-owned-fixture".into(),
        certificate_sha256: f.server.allowed_client_sha256[0].clone(),
        not_after_unix_secs: now + 60,
        revoked: false,
    });
    publish_snapshot(&path, &registry).unwrap();
    f.server.allowed_client_sha256.clear();
    f.server.device_registry = Some(path.clone());
    let server = Server::load(&f.server).unwrap();
    let _watcher = server.start_registry_watcher().unwrap();
    let baseline = server.handshakes.permits.available_permits();
    let client = Client::load(&f.client).unwrap();
    let p = profile().await;
    let (a, b) = tokio::io::duplex(1024);
    let origin = Instant::now();
    let end = origin + Duration::from_secs(4);
    let owned_server = server.clone();
    let admitted = p.clone();
    let mut receiver = OwnedTask(Some(tokio::spawn(async move {
        receive_once(&owned_server, &None, b, admitted, origin, end).await
    })));
    let mut unrelated = OwnedTask(Some(tokio::spawn(std::future::pending::<()>())));
    let mut stream = client.connect(a).await.unwrap();
    stream.write_all(ADMISSION).await.unwrap();
    stream.write_all(&p.descriptor().unwrap()).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), ACCEPT);
    assert_eq!(server.handshakes.permits.available_permits(), baseline - 1);
    registry.generation += 1;
    registry.devices[0].revoked = true;
    publish_snapshot(&path, &registry).unwrap();
    let failure = receiver.finish(end).await.err().unwrap();
    assert_eq!(failure.error_kind, "PermissionDenied");
    assert_eq!(failure.confirmed_prefix.accepted_packets, 0);
    assert!(!failure.confirmed_prefix.collector_started);
    assert!(!failure.accepted_delivery_complete);
    assert_eq!(server.handshakes.permits.available_permits(), baseline);
    assert!(timeout_at(end, stream.read_u8()).await.unwrap().is_err());
    assert!(!unrelated.0.as_ref().unwrap().is_finished());
    let task = unrelated.0.take().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[cfg_attr(not(unix), ignore = "export needs Unix 0600 files")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn slow_research_export_cannot_delay_decoded_byte() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("poisson.jsonl");
    let export = crate::research_export::Exporter::open(&crate::research_export::ExportConfig {
        path: path.clone(),
        works: vec![crate::research_export::ResearchWork::PoissonPacketChannels],
        max_bytes: 1024 * 1024,
    })
    .unwrap();
    let mut trace = crate::research_export::Trace::optional(
        Some(&export),
        crate::research_export::ResearchWork::PoissonPacketChannels,
    )
    .unwrap();
    export.stall_next_write(Duration::from_millis(800));
    let (mut reader, mut writer) = tokio::io::duplex(64);
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = seen.clone();
    let peer = tokio::spawn(async move {
        let byte = timeout_at(
            Instant::now() + Duration::from_millis(250),
            reader.read_u8(),
        )
        .await;
        if matches!(byte, Ok(Ok(DECODED))) {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let published = tokio::spawn(async move {
        let final_at = Instant::now() + Duration::from_millis(30);
        let end = Instant::now() + Duration::from_secs(3);
        super::commit_decoded_byte(&mut writer, final_at, end, &mut trace, 1, 0).await
    });
    peer.await.unwrap();
    assert!(
        seen.load(std::sync::atomic::Ordering::SeqCst),
        "DECODED must be flushed before a slow research-export write"
    );
    published.await.unwrap().unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("control_decoded"));
    assert!(!text.contains("payload"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
