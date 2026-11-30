use aegis_core::traffic_privacy::netshaper::{
    NetShaperConfig, NetShaperMaterial, NetShaperProfile, NetShaperSession,
};
use aegis_core::traffic_privacy::{
    bittraps::{BitTrapsConfig, BitTrapsMaterial, BitTrapsSession, BitTrapsSettings},
    epoch_stream::{PublicEpochPlan, VERSION},
    shaping_observation::{LocalShapingObserver, Metric},
};
use rand::SeedableRng;
use std::time::Duration;
use tokio::time::Instant;

#[test]
fn observer_storage_is_bounded() {
    let observer = LocalShapingObserver::default();
    let bytes = std::mem::size_of_val(&observer);
    for n in 0..100_000 {
        observer.record(Metric::QueueBytes, n);
    }
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.metrics.len(), 10);
    assert_eq!(snapshot.metrics[Metric::QueueBytes as usize].count, 100_000);
    assert_eq!(std::mem::size_of_val(&observer), bytes);
    assert!(snapshot.metrics[Metric::QueueBytes as usize].p99 >= 99_000);
}

#[tokio::test(start_paused = true)]
async fn observer_cannot_block_public_tick() {
    let profile = BitTrapsConfig::new(
        2,
        Duration::from_millis(10),
        Duration::from_millis(5),
        8,
        vec![(8, 1)],
    )
    .unwrap();
    let observer = LocalShapingObserver::default();
    let sent = BitTrapsSession::new(
        profile,
        BitTrapsMaterial::from_preprovisioned([7; 32].into()),
    )
    .unwrap()
    .with_local_observer(observer.clone())
    .send(
        &b"hello"[..],
        tokio::io::sink(),
        Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(sent.wire_bytes, 64);
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.metrics[Metric::LatenessNs as usize].count, 2);
    assert_eq!(snapshot.metrics[Metric::UsefulBytes as usize].sum, 5);
    assert_eq!(snapshot.metrics[Metric::TailBytes as usize].max, 0);
}

#[tokio::test(start_paused = true)]
async fn netshaper_observer_preserves_wire_rng_and_accounting() {
    check_netshaper_wire(false).await;
}

#[tokio::test(start_paused = true)]
async fn netshaper_observer_covers_all_epochs_without_changing_wire() {
    check_netshaper_wire(true).await;
}

async fn check_netshaper_wire(multi_epoch: bool) {
    let profile = NetShaperProfile::new(
        3,
        Duration::from_millis(10),
        Duration::from_millis(30),
        Duration::from_millis(5),
        8,
        8,
        8,
        3,
        2,
    )
    .unwrap();
    let mut config = NetShaperConfig::from(profile);
    if multi_epoch {
        config.epoch_stream = Some(PublicEpochPlan {
            version: VERSION,
            epochs: 2,
        });
        config.rho_limit_n = "6".into();
    }
    let profile = NetShaperProfile::try_from(config).unwrap();
    let descriptor = profile.descriptor_sha256();
    let observer = LocalShapingObserver::default();
    let mut wires = Vec::new();
    let mut receipts = Vec::new();
    for enabled in [false, true] {
        let mut session = NetShaperSession::new(
            profile.clone(),
            NetShaperMaterial::from_preprovisioned([9; 32].into(), [3; 8]),
        );
        if enabled {
            session = session.with_local_observer(observer.clone());
        }
        let mut wire = Vec::new();
        let mut rng = rand::rngs::StdRng::seed_from_u64(41);
        let sent = session
            .send_with_rng(
                &b"hello"[..],
                &mut wire,
                Instant::now() + Duration::from_secs(1),
                &mut rng,
            )
            .await
            .unwrap();
        receipts.push((
            sent.accounting.releases,
            sent.accounting.rho_numerator,
            sent.accounting.rho_denominator,
            sent.pending_bytes,
            sent.input_eof_observed,
        ));
        if multi_epoch {
            let received = NetShaperSession::new(
                profile.clone(),
                NetShaperMaterial::from_preprovisioned([9; 32].into(), [3; 8]),
            )
            .receive(&wire[..], Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
            assert_eq!(&received[..], b"hello");
        }
        wires.push(wire);
    }
    assert_eq!(wires[0], wires[1]);
    assert_eq!(receipts[0], receipts[1]);
    assert_eq!(profile.descriptor_sha256(), descriptor);
    let s = observer.snapshot();
    let slots = if multi_epoch { 6 } else { 3 };
    assert_eq!(receipts[0].0, slots);
    assert_eq!(
        s.metrics[Metric::SamplerFuel as usize].count,
        u64::from(slots)
    );
    assert_eq!(
        s.metrics[Metric::LatenessNs as usize].count,
        u64::from(slots)
    );
    assert_eq!(
        s.metrics[Metric::WriteStallNs as usize].count,
        u64::from(slots)
    );
    assert!(s.metrics[Metric::SamplerFuel as usize].sum > 0);
    // A matching wire/accounting receipt may still describe an unfinished source.
    let refused = !receipts[0].4 || receipts[0].3 > 0;
    assert_eq!(s.metrics[Metric::Refused as usize].sum, u64::from(refused));
    if multi_epoch {
        assert!(!refused);
    }
}

#[tokio::test(start_paused = true)]
async fn write_timeout_is_counted_with_stall_and_tail() {
    let observer = LocalShapingObserver::default();
    let profile = BitTrapsConfig::new(
        2,
        Duration::from_millis(10),
        Duration::from_millis(5),
        8,
        vec![(4, 1)],
    )
    .unwrap();
    let (writer, _blocked_reader) = tokio::io::duplex(1);
    assert!(BitTrapsSession::new(
        profile,
        BitTrapsMaterial::from_preprovisioned([8; 32].into())
    )
    .unwrap()
    .with_local_observer(observer.clone())
    .send(
        &b"abcdefgh"[..],
        writer,
        Instant::now() + Duration::from_secs(1)
    )
    .await
    .is_err());
    let s = observer.snapshot();
    assert_eq!(s.metrics[Metric::Refused as usize].sum, 1);
    assert_eq!(s.metrics[Metric::WriteStallNs as usize].count, 1);
    // Includes in-flight bytes until a whole frame completes locally.
    assert_eq!(s.metrics[Metric::TailBytes as usize].max, 8);
    assert_eq!(s.metrics[Metric::UsefulBytes as usize].sum, 0);
}

#[tokio::test(start_paused = true)]
async fn bittraps_observer_preserves_service_draws_and_exact_wire() {
    check_bittraps_wire(false).await;
}

#[tokio::test(start_paused = true)]
async fn bittraps_observer_covers_all_epochs_without_changing_wire() {
    check_bittraps_wire(true).await;
}

async fn check_bittraps_wire(multi_epoch: bool) {
    let profile = BitTrapsConfig::new(
        3,
        Duration::from_millis(10),
        Duration::from_millis(5),
        8,
        vec![(0, 1), (4, 2), (8, 3)],
    )
    .unwrap();
    let mut settings = BitTrapsSettings::from(profile);
    if multi_epoch {
        settings.epoch_stream = Some(PublicEpochPlan {
            version: VERSION,
            epochs: 2,
        });
    }
    let profile = BitTrapsConfig::try_from(settings).unwrap();
    let observer = LocalShapingObserver::default();
    let mut wires = Vec::new();
    let mut tails = Vec::new();
    for enabled in [false, true] {
        let mut session = BitTrapsSession::new(
            profile.clone(),
            BitTrapsMaterial::from_preprovisioned([9; 32].into()),
        )
        .unwrap();
        if enabled {
            session = session.with_local_observer(observer.clone());
        }
        let mut wire = Vec::new();
        let mut rng = rand::rngs::StdRng::seed_from_u64(51);
        let sent = session
            .send_with_rng(
                &b"abcdefgh"[..],
                &mut wire,
                Instant::now() + Duration::from_secs(1),
                &mut rng,
            )
            .await
            .unwrap();
        tails.push((
            sent.pending_bytes,
            sent.padding_bytes,
            sent.delivered_input_bytes,
        ));
        if multi_epoch {
            let received = BitTrapsSession::new(
                profile.clone(),
                BitTrapsMaterial::from_preprovisioned([9; 32].into()),
            )
            .unwrap()
            .receive(&wire[..], Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
            assert_eq!(&received[..], b"abcdefgh");
        }
        wires.push(wire);
    }
    assert_eq!(wires[0], wires[1]);
    assert_eq!(tails[0], tails[1]);
    let snapshot = observer.snapshot();
    let slots = if multi_epoch { 6 } else { 3 };
    assert_eq!(snapshot.metrics[Metric::SamplerFuel as usize].count, slots);
    assert_eq!(snapshot.metrics[Metric::LatenessNs as usize].count, slots);
    assert_eq!(snapshot.metrics[Metric::WriteStallNs as usize].count, slots);
}

#[tokio::test(start_paused = true)]
async fn unfinished_streams_are_refused_with_or_without_pending_bytes() {
    for multi_epoch in [false, true] {
        for eof_known in [false, true] {
            let plan = multi_epoch.then_some(PublicEpochPlan {
                version: VERSION,
                epochs: 2,
            });
            let bit = BitTrapsConfig::try_from(BitTrapsSettings {
                slots: 2,
                cadence_ms: 10,
                io_timeout_ms: 5,
                queue_cap: 64,
                service: vec![(1, 1)],
                epoch_stream: plan.clone(),
            })
            .unwrap();
            let net = NetShaperProfile::try_from(NetShaperConfig {
                slots: 2,
                cadence_ms: 10,
                window_ms: 20,
                io_timeout_ms: 5,
                queue_cap: 64,
                release_cap: 1,
                sigma_bytes: 64,
                rho_limit_n: "2".into(),
                rho_limit_d: "1".into(),
                privacy_budget: None,
                epoch_stream: plan,
            })
            .unwrap();
            let bit_observer = LocalShapingObserver::default();
            let net_observer = LocalShapingObserver::default();
            // Keep empty sources open to distinguish an empty queue from actual EOF.
            let (_bit_source, bit_input) = tokio::io::duplex(64);
            let (_net_source, net_input) = tokio::io::duplex(64);
            let payload = [1u8; 32];
            let bit_input: Box<dyn tokio::io::AsyncRead + Unpin> = if eof_known {
                Box::new(&payload[..])
            } else {
                Box::new(bit_input)
            };
            let net_input: Box<dyn tokio::io::AsyncRead + Unpin> = if eof_known {
                Box::new(&payload[..])
            } else {
                Box::new(net_input)
            };
            let sent_bit =
                BitTrapsSession::new(bit, BitTrapsMaterial::from_preprovisioned([7; 32].into()))
                    .unwrap()
                    .with_local_observer(bit_observer.clone())
                    .send(
                        bit_input,
                        tokio::io::sink(),
                        Instant::now() + Duration::from_secs(1),
                    )
                    .await
                    .unwrap();
            let sent_net = NetShaperSession::new(
                net,
                NetShaperMaterial::from_preprovisioned([9; 32].into(), [3; 8]),
            )
            .with_local_observer(net_observer.clone())
            .send_with_rng(
                net_input,
                tokio::io::sink(),
                Instant::now() + Duration::from_secs(1),
                &mut rand::rngs::StdRng::seed_from_u64(41),
            )
            .await
            .unwrap();
            assert_eq!(sent_bit.input_eof_observed, eof_known);
            assert_eq!(sent_net.input_eof_observed, eof_known);
            assert_eq!(sent_bit.pending_bytes > 0, eof_known);
            assert_eq!(sent_net.pending_bytes > 0, eof_known);
            for observer in [bit_observer, net_observer] {
                let snapshot = observer.snapshot();
                assert_eq!(snapshot.metrics[Metric::Refused as usize].count, 1);
                assert_eq!(snapshot.metrics[Metric::Refused as usize].sum, 1);
                assert_eq!(
                    snapshot.metrics[Metric::TailBytes as usize].max > 0,
                    eof_known
                );
            }
        }
    }
}
