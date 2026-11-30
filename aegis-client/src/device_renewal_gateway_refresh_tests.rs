//! Gateway lease ACK refresh inside one authenticated relay session, against
//! the real relay, registry and issuer fixture. A counting TCP proxy in front
//! of the relay proves that refreshes open no new connection and lets a test
//! cut the stream without closing it.
use super::*;
use crate::device_renewal::Supervisor;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

const LEASE_MINIMUM: Duration = Duration::from_secs(1);

fn retained_ack_closes_gateway(deadline: anyhow::Result<Option<Instant>>) -> anyhow::Result<bool> {
    match deadline {
        Ok(Some(deadline)) => {
            Ok(deadline.saturating_duration_since(Instant::now()) < LEASE_MINIMUM)
        }
        // Only the protected issuance refusals expected in this scenario are
        // closure evidence. In particular, a poisoned ACK mutex must fail the
        // test rather than produce a false positive within the 3 s bound.
        Err(error)
            if matches!(
                error.to_string().as_str(),
                "device identity or renewal state became invalid"
                    | "device issuance changed; authenticated restart required"
                    | "device certificate changed; authenticated restart required"
                    | "online issuance changed; authenticated restart required"
            ) =>
        {
            Ok(true)
        }
        Err(error) => Err(error),
        Ok(None) => anyhow::bail!("gateway fixture lost its retained ACK"),
    }
}

#[test]
fn gateway_revocation_does_not_count_retained_ack_lock_failure_as_closed() {
    for message in [
        "retained ACK lock failed",
        "online acknowledgement owner failed",
    ] {
        let result = retained_ack_closes_gateway(Err(anyhow::anyhow!(message)));
        assert!(result.is_err(), "a broken fixture is not gateway closure");
    }
}

#[test]
fn gateway_revocation_counts_only_issuance_refusal_or_short_lease_as_closed() {
    assert!(retained_ack_closes_gateway(Err(anyhow::anyhow!(
        "device identity or renewal state became invalid"
    )))
    .unwrap());
    assert!(retained_ack_closes_gateway(Ok(Some(Instant::now()))).unwrap());
    assert!(
        !retained_ack_closes_gateway(Ok(Some(Instant::now() + Duration::from_secs(10)))).unwrap()
    );
    assert!(retained_ack_closes_gateway(Ok(None)).is_err());
    assert!(retained_ack_closes_gateway(Err(anyhow::anyhow!("unexpected failure"))).is_err());
}

struct CountingProxy {
    accepted: Arc<AtomicUsize>,
    blackhole: Arc<AtomicBool>,
    /// One-way delay added before forwarding each chunk.
    delay_ms: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CountingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    blackhole: Arc<AtomicBool>,
    delay_ms: Arc<AtomicU64>,
) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = match from.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        // A cut keeps both TCP connections open and silently drops bytes,
        // so only the client's own refresh budget can notice the loss.
        if blackhole.load(Ordering::SeqCst) {
            continue;
        }
        let delay = delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        if to.write_all(&buffer[..read]).await.is_err() {
            return;
        }
    }
}

impl CountingProxy {
    async fn spawn(listen: std::net::SocketAddr, target: std::net::SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind(listen).await.unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let blackhole = Arc::new(AtomicBool::new(false));
        let delay_ms = Arc::new(AtomicU64::new(0));
        let (count, cut, delay) = (accepted.clone(), blackhole.clone(), delay_ms.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let cut = cut.clone();
                let delay = delay.clone();
                tokio::spawn(async move {
                    let Ok(upstream) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    let (client_read, client_write) = client.into_split();
                    let (upstream_read, upstream_write) = upstream.into_split();
                    tokio::join!(
                        pump(client_read, upstream_write, cut.clone(), delay.clone()),
                        pump(upstream_read, client_write, cut, delay),
                    );
                });
            }
        });
        Self {
            accepted,
            blackhole,
            delay_ms,
            task,
        }
    }

    fn connects(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// An enrolled, redeemed identity with a running relay behind a proxy.
async fn gateway_fixture() -> (Fixture, Server, CountingProxy, aegis_core::Settings) {
    let mut f = Fixture::new().await;
    // These tests exercise the short ACK lease, not certificate renewal. The
    // shared enrollment fixture's 90 s identity can become renewal-due during
    // setup/contention (including the issuer's validity backdate).
    f.config.issuer.lifetime_secs = 3600;
    let authority = f.server().await;
    redeem(&RedeemArgs {
        identity_dir: f.identity.clone(),
        bundle_dir: f.bundle.clone(),
        invitation_file: Some(f.invitation.clone()),
    })
    .await
    .unwrap();
    authority.stop().await;
    // The profile pins the relay address, so the proxy takes that address
    // and the relay listens behind it.
    let behind = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let relay = f
        .relay_listening(&f.config.issuer.registry, None, behind)
        .await;
    let proxy = CountingProxy::spawn(f.relay_address, behind).await;
    let settings = f.settings();
    (f, relay, proxy, settings)
}

fn remaining(supervisor: &Supervisor) -> Duration {
    supervisor
        .retained_ack_deadline_for_test()
        .unwrap()
        .unwrap()
        .saturating_duration_since(Instant::now())
}

#[tokio::test]
async fn gateway_fixture_identity_stays_ready_for_the_refresh_scenario() {
    let (f, relay, _proxy, _settings) = gateway_fixture().await;
    // Fixture setup/CPU contention must not turn an ACK-refresh test into
    // certificate renewal. Check the clock explicitly, without a real wait.
    let status = store::online_status(&f.identity, registry::unix_now().unwrap() + 120).unwrap();
    assert_eq!(status.state, "ready");
    assert!(!status.renewal_due && !status.pending);
    relay.stop().await;
}

#[tokio::test]
async fn gateway_refresh_keeps_one_stream_current_beyond_ten_seconds() {
    let (_f, relay, proxy, settings) = gateway_fixture().await;
    let supervisor = Supervisor::start(Some(&_f.bundle), &settings)
        .await
        .unwrap();
    let before_refresh = proxy.connects();
    let mut refresher = supervisor.start_gateway_refresh().await.unwrap();
    let opened = proxy.connects();
    assert_eq!(
        opened,
        before_refresh + 1,
        "one connection for the refresh stream"
    );
    let started = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let mut refreshed_at = Vec::new();
    // Sample the retained ACK as the 200 ms lease heartbeat would.
    while started.elapsed() < Duration::from_secs(11) {
        tokio::select! {
            // A resumed runtime can make the finished refresh and the 200 ms
            // sample ready together. Install the ACK the refresher already
            // produced, then sample. The 1 s floor is unchanged.
            biased;
            refreshed = refresher.next() => {
                supervisor.replace_gateway_ack(refreshed.unwrap()).unwrap();
                refreshed_at.push(Instant::now());
            }
            _ = tick.tick() => {
                let left = remaining(&supervisor);
                assert!(left >= LEASE_MINIMUM, "lease packet would see only {left:?}");
            }
        }
    }
    assert_eq!(proxy.connects(), opened, "no new connection per refresh");
    assert!(
        (7..=30).contains(&refreshed_at.len()),
        "about one refresh per second, saw {}",
        refreshed_at.len()
    );
    let gaps: Vec<Duration> = refreshed_at.windows(2).map(|w| w[1] - w[0]).collect();
    let (shortest, longest) = (gaps.iter().min().unwrap(), gaps.iter().max().unwrap());
    assert!(
        *longest <= Duration::from_millis(1700),
        "refresh gap {longest:?}"
    );
    assert!(
        *longest - *shortest >= Duration::from_millis(20),
        "refresh cadence is strictly periodic: {gaps:?}"
    );
    drop(refresher);
    drop(supervisor);
    relay.stop().await;
}

#[tokio::test]
async fn gateway_refresh_revocation_closes_within_three_seconds() {
    let (f, relay, _proxy, settings) = gateway_fixture().await;
    let supervisor = Supervisor::start(Some(&f.bundle), &settings).await.unwrap();
    let mut refresher = supervisor.start_gateway_refresh().await.unwrap();
    // Let a few refreshes run on the stream before the registry changes.
    for _ in 0..2 {
        supervisor
            .replace_gateway_ack(refresher.next().await.unwrap())
            .unwrap();
    }
    aegis_server::devices::revoke(&f.config.issuer.registry, "device-a").unwrap();
    let revoked = Instant::now();
    // The gateway is closed once the refresher fails or the retained ACK can
    // no longer back a lease packet (less than the lease minimum left).
    let closed_at = loop {
        tokio::select! {
            refreshed = refresher.next() => match refreshed {
                Ok(observed) => {
                    if let Err(error) = supervisor.replace_gateway_ack(observed) {
                        assert!(retained_ack_closes_gateway(Err(error))
                            .expect("retained ACK replacement must not fail internally"));
                        break Instant::now();
                    }
                }
                Err(_) => break Instant::now(),
            },
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                // Revocation can invalidate the protected identity before
                // refresher.next() reports it. That is already closed, not an
                // invariant failure in the retained-ACK test accessor.
                if retained_ack_closes_gateway(supervisor.retained_ack_deadline_for_test())
                    .expect("retained ACK observation must not fail internally") {
                    break Instant::now();
                }
            }
        }
        assert!(
            revoked.elapsed() < Duration::from_secs(10),
            "gateway never closed"
        );
    };
    assert!(
        closed_at - revoked <= Duration::from_secs(3),
        "revocation closed the gateway after {:?}",
        closed_at - revoked
    );
    drop(refresher);
    drop(supervisor);
    relay.stop().await;
}

#[tokio::test]
async fn gateway_refresh_loss_closes_within_the_lease_budget() {
    let (f, relay, proxy, settings) = gateway_fixture().await;
    let supervisor = Supervisor::start(Some(&f.bundle), &settings).await.unwrap();
    let mut refresher = supervisor.start_gateway_refresh().await.unwrap();
    supervisor
        .replace_gateway_ack(refresher.next().await.unwrap())
        .unwrap();
    let connects = proxy.connects();
    proxy.blackhole.store(true, Ordering::SeqCst);
    let cut = Instant::now();
    let mut budget_end = supervisor
        .retained_ack_deadline_for_test()
        .unwrap()
        .unwrap()
        - LEASE_MINIMUM;
    // A refresh already answered before the cut may still be delivered.
    while let Ok(observed) = tokio::time::timeout(Duration::from_secs(5), refresher.next())
        .await
        .expect("refresh loss must end the refresher")
    {
        budget_end = observed.valid_until() - LEASE_MINIMUM;
        supervisor.replace_gateway_ack(observed).unwrap();
    }
    let failed = Instant::now();
    // The failure arrives before any lease packet could rely on an ACK with
    // less than the minimum left; the refresher never reconnected.
    assert!(
        failed <= budget_end + Duration::from_millis(250),
        "refresh loss noticed {:?} after the cut, past the lease budget",
        failed - cut
    );
    assert_eq!(
        proxy.connects(),
        connects,
        "no reconnect behind the gateway"
    );
    drop(refresher);
    drop(supervisor);
    relay.stop().await;
}

#[tokio::test]
async fn gateway_refresh_survives_a_slow_path_within_its_budget() {
    // 150 ms each way (300 ms round trip) on the established stream: the
    // refresher must keep >=1 s at every lease sample without reconnecting.
    let (f, relay, proxy, settings) = gateway_fixture().await;
    let supervisor = Supervisor::start(Some(&f.bundle), &settings).await.unwrap();
    let mut refresher = supervisor.start_gateway_refresh().await.unwrap();
    let opened = proxy.connects();
    proxy.delay_ms.store(150, Ordering::SeqCst);
    let started = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let mut refreshes = 0;
    while started.elapsed() < Duration::from_secs(6) {
        tokio::select! {
            biased;
            refreshed = refresher.next() => {
                supervisor.replace_gateway_ack(refreshed.unwrap()).unwrap();
                refreshes += 1;
            }
            _ = tick.tick() => {
                let left = remaining(&supervisor);
                assert!(left >= LEASE_MINIMUM, "lease packet would see only {left:?}");
            }
        }
    }
    assert!(refreshes >= 4, "only {refreshes} refreshes on a slow path");
    assert_eq!(proxy.connects(), opened);
    drop(refresher);
    drop(supervisor);
    relay.stop().await;
}

#[tokio::test]
async fn relay_closes_a_refresh_stream_that_stops_asking() {
    let (f, relay, _proxy, settings) = gateway_fixture().await;
    let supervisor = Supervisor::start(Some(&f.bundle), &settings).await.unwrap();
    let expected = crate::device_identity::store::online_expectation(
        &f.identity,
        f.profile().digest(),
        registry::unix_now().unwrap(),
    )
    .unwrap();
    let (mut session, first) = crate::relay::open_policy_refresh(&settings.relay, &expected)
        .await
        .unwrap();
    assert!(first > Instant::now());
    // Past the 3 s cap the relay holds no reason to keep the stream.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert!(session.refresh(&expected).await.is_err());
    drop(session);
    drop(supervisor);
    relay.stop().await;
}

#[tokio::test]
async fn concurrent_protected_reads_never_report_a_false_renewal_condition() {
    // KVM r2: the periodic monitor, the 200 ms heartbeat check and the 1 s
    // refresh each open the identity store, whose lock is exclusive and
    // non-blocking. Without in-process serialization one of two concurrent
    // checks saw "busy", reported renewal/recovery and closed the gateway.
    let (f, relay, _proxy, _settings) = gateway_fixture().await;
    relay.stop().await;
    let digest = f.profile().digest().to_owned();
    let expected =
        store::online_expectation(&f.identity, &digest, registry::unix_now().unwrap()).unwrap();
    let start = std::sync::Arc::new(std::sync::Barrier::new(2));
    let monitors = {
        let (identity, digest, expected, start) = (
            f.identity.clone(),
            digest.clone(),
            expected.clone(),
            start.clone(),
        );
        std::thread::spawn(move || {
            start.wait();
            (0..150)
                .filter(|_| {
                    std::thread::yield_now();
                    crate::device_renewal::monitor(&identity, &digest, &expected).is_some()
                })
                .count()
        })
    };
    let refreshes = {
        let (identity, digest, certificate, start) = (
            f.identity.clone(),
            digest.clone(),
            expected.certificate_sha256.clone(),
            start.clone(),
        );
        std::thread::spawn(move || {
            start.wait();
            (0..150)
                .filter(|_| {
                    std::thread::yield_now();
                    crate::device_renewal::current_expectation(&identity, &digest, &certificate)
                        .is_err()
                })
                .count()
        })
    };
    assert_eq!(monitors.join().unwrap(), 0, "monitor saw a false condition");
    assert_eq!(
        refreshes.join().unwrap(),
        0,
        "refresh saw a false condition"
    );
}
