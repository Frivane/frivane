// Shared only by unit regressions and the isolated live integration tests.
use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};

pub(super) struct Fixture {
    pub(super) _dir: tempfile::TempDir,
    pub(super) client: ClientSettings,
    pub(super) server: ServerSettings,
}

pub(super) fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, ca.pem()).unwrap();
    let mut identities = Vec::new();
    for (name, usage) in [
        ("inner.test", ExtendedKeyUsagePurpose::ServerAuth),
        ("device.test", ExtendedKeyUsagePurpose::ClientAuth),
    ] {
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        let cert_path = dir.path().join(format!("{name}.pem"));
        let key_path = dir.path().join(format!("{name}.key"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        #[cfg(windows)]
        crate::windows_file::write_private_new(&key_path, key.serialize_pem().as_bytes(), false)
            .unwrap();
        #[cfg(not(windows))]
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        identities.push((
            cert_path,
            key_path,
            hex::encode(Sha256::digest(cert.der().as_ref())),
        ));
    }
    Fixture {
        client: ClientSettings {
            kx_floor: None,
            server_name: "inner.test".into(),
            server_ca: ca_path.clone(),
            cert: identities[1].0.clone(),
            key: identities[1].1.clone(),
        },
        server: ServerSettings {
            kx_floor: None,
            device_registry: None,
            cert: identities[0].0.clone(),
            key: identities[0].1.clone(),
            client_ca: ca_path,
            allowed_client_sha256: vec![identities[1].2.clone()],
            admission: Default::default(),
            handshake_timeout_ms: 1000,
            idle_timeout_ms: 1000,
        },
        _dir: dir,
    }
}

pub(super) fn settings() -> Settings {
    Settings {
        lambda_pps: 200,
        delta_pps: 20,
        reference_epsilon_milli: 500,
        service_mu_pps: 2000,
        buffering_ms: 200,
        block_ms: 100,
        bits_per_block: 6,
        payload_capacity: 1,
        max_word_events: 128,
        fifo_packets: 2048,
        total_packets: 8192,
        packet_bytes: 128,
        ready_lead_ms: 200,
        clock_uncertainty_us: 10_000,
        release_lateness_us: 10_000,
        drain_ms: 200,
        finalize_ms: 1000,
        precision_poll_budget: 2_000_000,
    }
}
pub(super) async fn profile() -> Profile {
    let mut sockets = Vec::new();
    for _ in 0..6 {
        sockets.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let addresses: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    Profile {
        resource_sha256: [1; 32],
        clock_drift: Some(timing::ClockDriftPolicy {
            max_relative_rate_ppb: 100_000,
        }),
        sender_application_bind: addresses[0],
        sender_application_peer: addresses[1],
        sender_packet_bind: addresses[2],
        receiver_packet_bind: addresses[3],
        receiver_application_bind: addresses[4],
        receiver_application_peer: addresses[5],
        timing: settings(),
    }
}

pub(super) struct OwnedTask<T>(pub(super) Option<tokio::task::JoinHandle<T>>);
impl<T> Drop for OwnedTask<T> {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}
impl<T> OwnedTask<T> {
    pub(super) async fn finish(&mut self, fixture_end: Instant) -> T {
        let task = self.0.as_mut().unwrap();
        let value = timeout_at(fixture_end, task).await.unwrap().unwrap();
        self.0.take();
        value
    }
}

pub(super) async fn application_sink(
    sink: UdpSocket,
    mut done_rx: tokio::sync::oneshot::Receiver<()>,
    consumer_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    consumer_progress: std::sync::Arc<tokio::sync::Notify>,
) -> Vec<u64> {
    let mut data = Vec::new();
    let mut buffer = [0; 128];
    loop {
        tokio::select! {
            biased;
            _ = &mut done_rx => break,
            read = sink.recv(&mut buffer) => {
                let n = read.unwrap();
                assert_eq!(n, 8);
                data.push(u64::from_be_bytes(buffer[..8].try_into().unwrap()));
                consumer_count.store(data.len(), std::sync::atomic::Ordering::Release);
                consumer_progress.notify_one();
            }
        }
    }
    data
}

// Cooperative fixture input starts only after the actual sender admits it.
// Readiness cancellation must remain a typed zero-input outcome, so it cannot
// replace the original TLS/admission refusal with a secondary task panic.
pub(super) async fn application_source(
    application: UdpSocket,
    ready_rx: tokio::sync::oneshot::Receiver<ApplicationReady>,
    end: Instant,
) -> (u64, Option<io::ErrorKind>) {
    application_source_with_ready_buffer(application, ready_rx, end, false).await
}

pub(super) async fn application_source_with_ready_buffer(
    application: UdpSocket,
    ready_rx: tokio::sync::oneshot::Receiver<ApplicationReady>,
    end: Instant,
    buffer_after_ready: bool,
) -> (u64, Option<io::ErrorKind>) {
    let ready = match timeout_at(end, ready_rx).await {
        Ok(Ok(ready)) => ready,
        Ok(Err(_)) => return (0, Some(io::ErrorKind::BrokenPipe)),
        Err(_) => return (0, Some(io::ErrorKind::TimedOut)),
    };
    // The positive queue test must supply genuine UDP input after authenticated
    // READY, with enough original-clock lead to survive host timer granularity.
    // It still sends through the same application socket; no queue is injected.
    let first = if buffer_after_ready {
        Instant::now()
    } else {
        ready.start
    };
    let mut interval = tokio::time::interval_at(first, Duration::from_millis(2));
    interval.set_missed_tick_behavior(if buffer_after_ready {
        tokio::time::MissedTickBehavior::Burst
    } else {
        tokio::time::MissedTickBehavior::Skip
    });
    let mut count = 0u64;
    loop {
        tokio::select! {
            biased;
            _ = sleep_until(end) => return (count, Some(io::ErrorKind::TimedOut)),
            _ = sleep_until(ready.covers_until) => return (count, None),
            _ = interval.tick() => {
                match application.send(&count.to_be_bytes()).await {
                    Ok(8) => count += 1,
                    Ok(_) => return (count, Some(io::ErrorKind::WriteZero)),
                    Err(error) => return (count, Some(error.kind())),
                }
            }
        }
    }
}
