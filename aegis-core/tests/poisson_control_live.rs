//! Real-time TLS/UDP checks run in their own Cargo test binary, after unit
//! tests, rather than competing with the crate's parallel CPU-heavy tests.
//! This isolates the fixture, NOT the protocol: original deadlines, fresh TLS
//! exporter material, UDP observations and the 10 ms release cutoff are intact.
#[cfg(windows)]
use aegis_core::windows_file;
use aegis_core::{
    secure_channel::{poisson_control::*, Client, ClientSettings, Server, ServerSettings},
    traffic_privacy::poisson_channel::{self as timing, Settings},
};
use std::{io, time::Duration};
use tokio::{
    net::UdpSocket,
    time::{sleep_until, timeout_at, Instant},
};
use zeroize::Zeroizing;

#[path = "../src/secure_channel/poisson_control_test_fixture.rs"]
mod fixture;
use fixture::*;

// Waiting is before origin/end: this is fixture admission, never extra runway
// for an admitted operation or permission to retry a real timing refusal.
static LIVE_FIXTURE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// Preserve existing full test names and `cargo test ... poisson_control` filters.
mod secure_channel {
    mod poisson_control {
        mod tests {
            use super::super::super::actual_fresh_tls_udp_case;

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn actual_fresh_tls_udp_timing_success_or_typed_failure_retains_owned_prefix() {
                actual_fresh_tls_udp_case(false).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn actual_fresh_tls_udp_service_queue_decodes_authenticated_message() {
                actual_fresh_tls_udp_case(true).await;
            }
        }
    }
}

async fn actual_fresh_tls_udp_case(require_delivery: bool) {
    let _fixture = LIVE_FIXTURE.lock().await;
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let p = profile().await;
    let application = UdpSocket::bind(p.sender_application_peer).await.unwrap();
    application
        .connect(p.sender_application_bind)
        .await
        .unwrap();
    let sink = UdpSocket::bind(p.receiver_application_peer).await.unwrap();
    sink.connect(p.receiver_application_bind).await.unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<ApplicationReady>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let observed_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let app_progress = std::sync::Arc::new(tokio::sync::Notify::new());
    let origin = Instant::now();
    let end = origin + Duration::from_secs(12);
    // Fixed, bounded TEST observation/retirement allowance, chosen before the
    // exchange. Never passed to the SDK or application source. A legitimate
    // original-end refusal must remain observable, not become a fixture panic.
    let fixture_end = end + Duration::from_secs(5);
    // Actual owned deterministic input, NOT proof of a Poisson source or M/M/1.
    let source = if require_delivery {
        tokio::spawn(application_source_with_ready_buffer(
            application,
            ready_rx,
            end,
            true,
        ))
    } else {
        tokio::spawn(application_source(application, ready_rx, end))
    };
    let mut producer = OwnedTask(Some(source));
    let mut consumer = OwnedTask(Some(tokio::spawn(application_sink(
        sink,
        done_rx,
        observed_count.clone(),
        app_progress.clone(),
    ))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(
        tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let a = a.unwrap();
    let b = b.unwrap().0;
    a.set_nodelay(true).unwrap();
    b.set_nodelay(true).unwrap();
    let (sent, received) = tokio::join!(
        send_once_with_ready(
            &client,
            &None,
            a,
            p.clone(),
            Zeroizing::new(b"z".to_vec()),
            ApplicationControl {
                origin,
                end,
                ready: Some(Box::new(move |ready| {
                    ready_tx.send(ready).ok();
                }))
            }
        ),
        receive_once(&server, &None, b, p.clone(), origin, end)
    );
    let (sent, received) = match (sent, received) {
        (Ok(sent), Ok(received)) => (sent, received),
        (left, right) => {
            // Scheduling/service/decoder failure is NOT positive delivery.
            // Preserve both typed prefixes and producer I/O before cleanup.
            if let Err(failure) = &left {
                println!(
                    "actual_sender_refusal={}",
                    serde_json::to_string(failure).unwrap()
                );
            }
            if let Err(failure) = &right {
                println!(
                    "actual_receiver_refusal={}",
                    serde_json::to_string(failure).unwrap()
                );
            }
            // Tell the consumer to stop before waiting for the producer. Its
            // lifetime is owned by the coordinator, not the SDK's original end.
            done_tx.send(()).ok();
            let originals = consumer.finish(fixture_end).await;
            let (offered, producer_terminal) = producer.finish(fixture_end).await;
            println!("actual_cooperative_producer_count={offered} terminal={producer_terminal:?}");
            if let Err(failure) = left {
                assert!(!failure.accepted_delivery_complete);
                assert!(
                    failure.confirmed_prefix.sent_packets
                        <= failure.confirmed_prefix.accepted_packets
                );
                assert_eq!(
                    failure.confirmed_prefix.retained_packets,
                    failure.confirmed_prefix.accepted_packets
                        - failure.confirmed_prefix.sent_packets
                );
                assert!(offered as usize >= failure.confirmed_prefix.accepted_packets);
            }
            let failure = right
                .err()
                .expect("a sender failure must never expose an authenticated control hint");
            assert!(!failure.accepted_delivery_complete);
            assert!(
                failure.confirmed_prefix.delivered_packets
                    <= failure.confirmed_prefix.received_packets
            );
            assert!(originals.iter().copied().eq(0..originals.len() as u64));
            // Abort request is not terminal evidence. Observe actual bind after
            // exact owned Drop, bounded by fixture cleanup, never a new SDK end.
            timeout_at(fixture_end, async {
                loop {
                    match UdpSocket::bind(p.receiver_packet_bind).await {
                        Ok(socket) => {
                            drop(socket);
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                            tokio::task::yield_now().await
                        }
                        Err(e) => panic!("fixture port refusal: {:?}", e.kind()),
                    }
                }
            })
            .await
            .unwrap();
            assert!(
                !require_delivery,
                "fresh TLS positive delivery refused; typed evidence preserved above"
            );
            return;
        }
    };
    if require_delivery {
        assert!(sent.observations.service_queue_contract_v2);
        assert!(sent.observations.release_thread_joined);
        println!(
            "fresh_tls_service_queue_observations={}",
            serde_json::to_string(&sent.observations).unwrap()
        );
    }
    assert_eq!(received.payload.as_slice(), b"z");
    for receipt in [&sent, &received.receipt] {
        assert_eq!(
            receipt.decoder_approximation,
            timing::DecoderApproximation::ExperimentalUpperEndpoint
        );
        assert!(!receipt.clock_budget.physical_rate_bound_verified);
        assert!(
            receipt.clock_budget.decoder_uncertainty_ns
                <= u64::from(p.timing.clock_uncertainty_us) * 1000
        );
        assert!(receipt.clock_budget.reserved_drift_ns > 0);
    }
    assert!(sent.timing_control_authenticated);
    assert!(received.receipt.collector_terminal);
    assert!(!received.receipt.observations.service_model_verified);
    assert!(
        !received
            .receipt
            .application_origin_and_unique_sequence_verified
    );
    let (offered, producer_terminal) = producer.finish(fixture_end).await;
    assert_eq!(producer_terminal, None);
    let expected = sent.observations.accepted_packets;
    assert_eq!(expected, sent.observations.sent_packets);
    assert!(offered as usize >= expected);
    assert_eq!(received.receipt.observations.delivered_packets, expected);
    // A real packet-count barrier, not a wire delivery theorem or protocol clock.
    timeout_at(fixture_end, async {
        loop {
            let notified = app_progress.notified();
            if observed_count.load(std::sync::atomic::Ordering::Acquire) == expected {
                break;
            }
            notified.await;
        }
    })
    .await
    .unwrap();
    done_tx.send(()).ok();
    let originals = consumer.finish(fixture_end).await;
    assert_eq!(originals.len(), expected);
    assert!(originals.iter().copied().eq(0..expected as u64));
}
