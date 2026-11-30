//! Production client pool + real outer/inner TLS + production server.
//! Listener sentinels prove no loopback target/backup dial, not OS-wide egress.
use super::*;
use std::time::Duration;

pub(crate) use super::super::super::research_profiles as inventory;

async fn finish_server(serving: &mut Driver) {
    // All lifetime/replay assertions have already completed. The server may
    // still own an outer H2 connection: its unchanged graceful drain is 30s,
    // not this fixture's 5s watchdog. Auto-advance only during teardown, and
    // bound the actual join with native time rather than racing those timers.
    tokio::time::pause();
    let result =
        crate::relay::test_clock::wall_timeout(Duration::from_secs(5), &mut serving.0).await;
    tokio::time::resume();
    result.expect("research server shutdown timed out").unwrap();
}

#[tokio::test]
async fn research_shutdown_joins_with_idle_outer_still_owned() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (settings, mut server) = configs(dir.path(), "127.0.0.1:0");
    // Force the graceful-drain path, not a coincident admission timeout.
    server.limits.read_timeout_ms = 60_000;
    let grace = Duration::from_millis(server.limits.shutdown_grace_ms);
    let witness = aegis_server::phase_witness::ServerPhaseWitness::default();
    let observed = witness.clone();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let mut serving = Driver(tokio::spawn(async move {
        aegis_server::run_server_with_bound_ready_shutdown_and_witness(
            server,
            ready_tx,
            async {
                let _ = stop_rx.await;
            },
            observed,
        )
        .await
        .unwrap();
    }));
    let address = tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .unwrap()
        .unwrap();
    let tcp = crate::relay::connect_carrier_tcp(address).await.unwrap();
    let tls = explicit_outer_tls(&settings.relay)
        .unwrap()
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (sender, connection) = h2::client::handshake(tls).await.unwrap();
    let mut peer = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !witness
            .snapshot()
            .iter()
            .any(|phase| phase.phase == "h2_established" && phase.observations == 1)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // Retain a real admitted outer connection through shutdown. Completion
    // must not depend on when the kernel reports a previous carrier's close.
    stop_tx.send(()).unwrap();
    let started = tokio::time::Instant::now();
    finish_server(&mut serving).await;
    assert!(started.elapsed() >= grace, "server skipped graceful drain");
    crate::relay::test_clock::wall_timeout(Duration::from_secs(5), &mut peer.0)
        .await
        .unwrap()
        .unwrap();
    drop(sender);
}

#[path = "research_dns_probe.rs"]
mod dns_probe;

#[derive(Clone, Copy, Debug)]
enum Refusal {
    OuterCertificate,
    InnerCertificate,
    DeviceIdentity,
    ExpiredIdentity,
    ExpiredCertificate,
    RevokedIdentity,
    Mismatch,
    ClientOnly,
    ServerOnly,
}

#[tokio::test]
async fn research_security_refusal_never_switches_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let profiles = inventory::profiles();
    assert_eq!(profiles.len(), 12, "missing-profile coverage gate");
    for (name, profile) in profiles {
        profile
            .validate()
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        for refusal in [
            Refusal::OuterCertificate,
            Refusal::InnerCertificate,
            Refusal::DeviceIdentity,
            Refusal::ExpiredIdentity,
            Refusal::ExpiredCertificate,
            Refusal::RevokedIdentity,
            Refusal::Mismatch,
            Refusal::ClientOnly,
            Refusal::ServerOnly,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (mut settings, mut server) = configs_with_expired_device(
                dir.path(),
                "127.0.0.1:0",
                matches!(refusal, Refusal::ExpiredCertificate),
            );
            settings.relay.authenticated_shaping = Some(profile.clone());
            settings.relay.udp_transport_priority = Some(vec![TunnelTransportFamily::GrpcDatagram]);
            server.transport.authenticated_shaping = Some(profile.clone());
            match refusal {
                Refusal::InnerCertificate => {
                    settings.relay.inner_tls.as_mut().unwrap().server_name =
                        "wrong-inner.test".into()
                }
                Refusal::DeviceIdentity => {
                    server
                        .transport
                        .inner_tls
                        .as_mut()
                        .unwrap()
                        .allowed_client_sha256 = vec!["00".repeat(32)]
                }
                Refusal::ExpiredIdentity | Refusal::RevokedIdentity => {
                    use secure_channel::registry::{DeviceRecord, DeviceRegistry};
                    let now = secure_channel::registry::unix_now().unwrap();
                    let inner = server.transport.inner_tls.as_mut().unwrap();
                    let mut registry = DeviceRegistry::new(now, 900).unwrap();
                    registry.devices.push(DeviceRecord {
                        device_id: "matrix-device".into(),
                        certificate_sha256: inner.allowed_client_sha256[0].clone(),
                        not_after_unix_secs: if matches!(refusal, Refusal::ExpiredIdentity) {
                            now - 1
                        } else {
                            now + 600
                        },
                        revoked: matches!(refusal, Refusal::RevokedIdentity),
                    });
                    let path = dir.path().join("matrix-registry.json");
                    #[cfg(not(windows))]
                    secure_channel::registry::publish_snapshot(&path, &registry).unwrap();
                    #[cfg(windows)]
                    {
                        // Fresh reader fixture only: production Windows
                        // registry publication remains Unsupported.
                        let digest = secure_channel::registry::registry_digest(&registry).unwrap();
                        let floor = secure_channel::registry::floor_path(&path);
                        let mut lock = path.as_os_str().to_os_string();
                        lock.push(".lock");
                        let floor_bytes = serde_json::to_vec(&serde_json::json!({
                            "version": 1, "generation": registry.generation,
                            "snapshot_sha256": hex::encode(digest),
                        }))
                        .unwrap();
                        aegis_core::windows_file::write_private_new(&floor, &floor_bytes, false)
                            .unwrap();
                        aegis_core::windows_file::write_private_new(
                            &path,
                            &serde_json::to_vec(&registry).unwrap(),
                            false,
                        )
                        .unwrap();
                        aegis_core::windows_file::write_private_new(
                            std::path::Path::new(&lock),
                            &[],
                            false,
                        )
                        .unwrap();
                        assert_eq!(
                            secure_channel::registry::registry_digest(
                                &DeviceRegistry::load(&path).unwrap()
                            )
                            .unwrap(),
                            digest
                        );
                    }
                    inner.allowed_client_sha256.clear();
                    inner.device_registry = Some(path);
                }
                Refusal::Mismatch => {
                    server
                        .transport
                        .authenticated_shaping
                        .as_mut()
                        .unwrap()
                        .max_wire_bytes += 4096
                }
                Refusal::ClientOnly => server.transport.authenticated_shaping = None,
                Refusal::ServerOnly => settings.relay.authenticated_shaping = None,
                Refusal::OuterCertificate | Refusal::ExpiredCertificate => {}
            }
            let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let resolver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
            let mut serving = Driver(tokio::spawn(async move {
                aegis_server::run_server_with_bound_ready_and_shutdown(server, ready_tx, async {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
            }));
            let address = tokio::time::timeout(Duration::from_secs(5), ready_rx)
                .await
                .unwrap()
                .unwrap();
            settings.relay.server = address.to_string();
            settings.relay.endpoints = [address, backup.local_addr().unwrap()]
                .into_iter()
                .map(|address| aegis_core::RelayEndpointSettings {
                    server: address.to_string(),
                    server_name: "localhost".into(),
                    masque_server: None,
                    masque_server_name: None,
                })
                .collect();
            if matches!(refusal, Refusal::OuterCertificate) {
                settings.relay.endpoints[0].server_name = "wrong-outer.test".into();
            }
            let (mut app, local) = local_pair().await;
            app.write_all(b"queued-application-must-not-replay")
                .await
                .unwrap();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let error = tokio::time::timeout(
                Duration::from_secs(10),
                crate::relay::run_relay_tunnel(
                    local,
                    &settings.relay,
                    "127.0.0.1".into(),
                    target.local_addr().unwrap().port(),
                    Some(b"initial-payload-must-not-replay"),
                    None,
                    Some(&tx),
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("{name}/{refusal:?}: relay did not terminate"))
            .unwrap_err();
            assert!(
                !retryable_pre_auth_failure(&error),
                "{name}/{refusal:?}: {error:#}"
            );
            let outcome = rx.try_recv().unwrap();
            assert!(outcome.timing.opened_after.is_none(), "{name}/{refusal:?}");
            assert_eq!(outcome.bytes_sent, 0, "{name}/{refusal:?}");
            assert_eq!(outcome.bytes_received_observed, 0, "{name}/{refusal:?}");
            assert!(rx.try_recv().is_err());
            dns_probe::assert_dns_refusal(&settings.relay, resolver.local_addr().unwrap()).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(50), resolver.recv_from(&mut [0; 512]))
                    .await
                    .is_err(),
                "{name}/{refusal:?}: native DNS/datagram egress"
            );
            // Queued accepts retain even a short-lived forbidden dial after
            // the relay has returned.
            for listener in [&backup, &target] {
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), listener.accept())
                        .await
                        .is_err(),
                    "{name}/{refusal:?}: forbidden dial"
                );
            }
            let mut output = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(1), app.read_to_end(&mut output))
                .await
                .unwrap();
            assert!(
                output.is_empty(),
                "{name}/{refusal:?}: unverified plaintext"
            );
            stop_tx.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), &mut serving.0)
                .await
                .unwrap()
                .unwrap();
        }
    }
}

#[test]
fn research_full_fifo_and_original_epoch_failure_never_replay() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for (name, original) in inventory::profiles() {
        for pressure in [false, true] {
            // A paused Tokio clock retains its offset after resume. Isolate
            // each case so later optimizer workers, whose deadlines cross into
            // std::Instant, never inherit a previous cover case's clock offset.
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let mut profile = original.clone();
                    eprintln!("research original epoch: {name}, full FIFO={pressure}");
                    // Keep complete public epochs; continuous owners retain one short,
                    // absolute lifetime. Neither EOF nor queue pressure renews it.
                    profile.session_timeout_ms =
                        if profile.net_shaper.is_some() || profile.bit_traps.is_some() {
                            7000
                        } else {
                            1000
                        };
                    if let Some(p) = &mut profile.adaptive_channel {
                        p.session_timeout_ms = 1000;
                    }
                    if let Some(p) = &mut profile.cover_stream {
                        p.session_timeout_ms = 1000;
                    }
                    if let Some(p) = &mut profile.liu_channel {
                        p.session_timeout_ms = 1000;
                    }
                    profile
                        .validate()
                        .unwrap_or_else(|error| panic!("{name}: {error}"));
                    let dir = tempfile::tempdir().unwrap();
                    let (mut settings, mut server) = configs(dir.path(), "127.0.0.1:0");
                    settings.relay.authenticated_shaping = Some(profile.clone());
                    let freeze_until_commit = profile.cover_stream.is_some();
                    server.transport.authenticated_shaping = Some(profile);
                    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
                    let mut serving = Driver(tokio::spawn(async move {
                        aegis_server::run_server_with_bound_ready_and_shutdown(
                            server,
                            ready_tx,
                            async {
                                let _ = stop_rx.await;
                            },
                        )
                        .await
                        .unwrap();
                    }));
                    let address = tokio::time::timeout(Duration::from_secs(5), ready_rx)
                        .await
                        .unwrap()
                        .unwrap();
                    settings.relay.server = address.to_string();
                    settings.relay.endpoints = [address, backup.local_addr().unwrap()]
                        .into_iter()
                        .map(|address| aegis_core::RelayEndpointSettings {
                            server: address.to_string(),
                            server_name: "localhost".into(),
                            masque_server: None,
                            masque_server_name: None,
                        })
                        .collect();
                    let (mut app, local) = local_pair().await;
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                    let payload = vec![0x5a; 16 * 1024 * 1024];
                    let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
                    // Cover records have no pacing timers. Establish the committed
                    // prefix with a frozen clock instead of racing their 1s lifetime
                    // against real TLS/token work and executor scheduling. The existing
                    // absolute deadlines are neither replaced nor renewed on resume.
                    let clock =
                        freeze_until_commit.then(crate::relay::test_clock::FrozenClock::new);
                    let work = async {
                        let relay = crate::relay::run_relay_tunnel(
                            local,
                            &settings.relay,
                            "127.0.0.1".into(),
                            target.local_addr().unwrap().port(),
                            Some(b"committed-once:"),
                            None,
                            Some(&tx),
                        );
                        // Hold the target open, deliberately do not drain its receive
                        // window. The much larger application source must backpressure.
                        let destination = async {
                            let (mut remote, _) = target.accept().await.unwrap();
                            let mut prefix = [0; b"committed-once:".len()];
                            remote.read_exact(&mut prefix).await.unwrap();
                            assert_eq!(&prefix, b"committed-once:");
                            committed_tx.send(()).unwrap();
                            remote
                        };
                        let writer = async {
                            committed_rx.await.unwrap();
                            if let Some(clock) = clock {
                                clock.finish().await;
                            }
                            if pressure {
                                // A host may absorb the whole payload into loopback
                                // socket buffers (Windows auto-tunes them to many MiB)
                                // before the runtime refuses. The refusal must still
                                // reach the source: keep writing until it fails; the
                                // outer timeout bounds the loop.
                                let mut result = app.write_all(&payload).await;
                                while result.is_ok() {
                                    result = app.write_all(&payload[..1024 * 1024]).await;
                                }
                                result
                            } else {
                                // No application half-close or record-budget exhaustion:
                                // an idle open source must fail at the original lifetime.
                                app.read_u8().await.map(|_| ())
                            }
                        };
                        tokio::join!(relay, writer, destination)
                    };
                    let (result, writing, mut remote) =
                        crate::relay::test_clock::wall_timeout(Duration::from_secs(12), work)
                            .await
                            .unwrap_or_else(|_| {
                                panic!("{name}: full FIFO renewed the original lifetime")
                            });
                    assert!(result.is_err(), "{name}: runtime refusal became success");
                    assert!(
                        writing.is_err(),
                        "{name}: source did not observe terminal refusal (full FIFO={pressure})"
                    );
                    let outcome = rx.try_recv().unwrap();
                    assert!(
                        outcome.timing.opened_after.is_some(),
                        "{name}: never reached actual runtime"
                    );
                    assert!(
                        outcome.bytes_sent > 0,
                        "{name}: no committed application bytes"
                    );
                    assert!(rx.try_recv().is_err());
                    let mut received = Vec::new();
                    tokio::time::timeout(Duration::from_secs(3), remote.read_to_end(&mut received))
                        .await
                        .unwrap_or_else(|_| panic!("{name}: target retained after refusal"))
                        .unwrap();
                    assert!(
                        received.iter().all(|byte| *byte == 0x5a),
                        "{name}: payload replay/reorder"
                    );
                    for listener in [&backup, &target] {
                        assert!(
                            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                                .await
                                .is_err(),
                            "{name}: post-commit replay/bypass dial"
                        );
                    }
                    stop_tx.send(()).unwrap();
                    finish_server(&mut serving).await;
                });
        }
    }
}
