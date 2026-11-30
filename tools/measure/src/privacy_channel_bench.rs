//! Local Rust channel workloads, not installed/capture or TLS evidence.
//! Run in a fresh, otherwise idle process: CPU is process user+system delta;
//! RSS is the process lifetime high-water mark (NOT a per-channel allocation).
//! No native QoS/scheduler policy, channel law, descriptor or limit is changed.
use aegis_core::traffic_privacy::{adaptive_channel as adaptive, liu_channel as liu};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{timeout_at, Instant},
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    config_json: PathBuf,
    #[arg(long)]
    output_json: PathBuf,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Channel {
    Adaptive {
        settings: adaptive::AdaptiveSettings,
    },
    Liu {
        settings: liu::LiuSettings,
    },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChannelLoadCase {
    channel: Channel,
    samples: usize,
    /// Use 37 to offer 4 workers + 32 waiters + overflow. Actual refusals are
    /// observed, not assumed: fast preparation need not saturate admission.
    concurrent: usize,
    /// One byte exercises short reads; the model payload bound exercises long reads.
    read_bytes: usize,
    records: usize,
    peer_delay_ms: u64,
    idle_ms: u64,
    /// Drop both streams after preparation/idle, rather than hiding cancellations.
    cancel: bool,
    deadline_ms: u64,
    limits: DeclaredLimits,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeclaredLimits {
    max_cpu_us_per_batch: u64,
    max_process_peak_rss_bytes: u64,
    max_p95_us: u64,
    max_p99_us: u64,
    min_useful_bytes_per_second: f64,
    max_wire_expansion: f64,
    max_refusal_permille: u16,
}

impl ChannelLoadCase {
    fn validate(&self) -> io::Result<()> {
        let payload = match &self.channel {
            Channel::Adaptive { settings } => {
                settings.validate()?;
                settings.payload_bytes()
            }
            Channel::Liu { settings } => {
                settings.validate()?;
                settings.payload_bytes()
            }
        };
        let l = &self.limits;
        if !(1..=100).contains(&self.samples)
            || !(1..=37).contains(&self.concurrent)
            || !(1..=payload).contains(&self.read_bytes)
            || self.records > 1_000_000
            || self.peer_delay_ms > 30_000
            || self.idle_ms > 3_600_000
            || !(1..=3_600_000).contains(&self.deadline_ms)
            || l.max_cpu_us_per_batch == 0
            || l.max_process_peak_rss_bytes == 0
            || l.max_p95_us == 0
            || l.max_p99_us < l.max_p95_us
            || !l.min_useful_bytes_per_second.is_finite()
            || l.min_useful_bytes_per_second < 0.0
            || !l.max_wire_expansion.is_finite()
            || l.max_wire_expansion < 1.0
            || l.max_refusal_permille > 1000
        {
            return Err(refused());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    wall_us: u64,
    cpu_us: Option<u64>,
    process_peak_rss_bytes: Option<u64>,
    latency_us: Vec<u64>,
    useful_bytes: u64,
    wire_bytes: Option<u64>,
    attempted: u64,
    refused: u64,
}

fn validate_sample(s: &Sample) -> io::Result<()> {
    if s.wall_us == 0
        || s.cpu_us.is_none()
        || s.process_peak_rss_bytes.is_none_or(|n| n == 0)
        || s.wire_bytes.is_none_or(|n| n < s.useful_bytes)
        || s.attempted == 0
        || s.refused > s.attempted
        || s.latency_us.len() as u64 != s.attempted
    {
        return Err(refused());
    }
    Ok(())
}

#[derive(Serialize)]
struct ChannelLoadReport {
    schema: &'static str,
    scope: &'static str,
    cpu_scope: &'static str,
    rss_scope: &'static str,
    declared_case: ChannelLoadCase,
    samples: Vec<Sample>,
    p95_us: u64,
    p99_us: u64,
    useful_bytes_per_second: f64,
    /// None for idle/cancel-only cases: no finite expansion can be claimed.
    wire_expansion: Option<f64>,
    refusal_rate: f64,
    admitted: bool,
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "channel load measurement refused",
    )
}

fn percentile(values: &[u64], percent: usize) -> u64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[(sorted.len() * percent).div_ceil(100).saturating_sub(1)]
}

fn receipt(case: ChannelLoadCase, samples: Vec<Sample>) -> io::Result<ChannelLoadReport> {
    case.validate()?;
    if samples.len() != case.samples {
        return Err(refused());
    }
    for s in &samples {
        validate_sample(s)?;
    }
    let latency: Vec<_> = samples
        .iter()
        .flat_map(|s| s.latency_us.iter().copied())
        .collect();
    let p95_us = percentile(&latency, 95);
    let p99_us = percentile(&latency, 99);
    let useful: u64 = samples.iter().map(|s| s.useful_bytes).sum();
    let wall: u64 = samples.iter().map(|s| s.wall_us).sum();
    let wire: u64 = samples.iter().map(|s| s.wire_bytes.unwrap()).sum();
    let attempted: u64 = samples.iter().map(|s| s.attempted).sum();
    let failures: u64 = samples.iter().map(|s| s.refused).sum();
    let useful_bytes_per_second = useful as f64 * 1_000_000.0 / wall as f64;
    let wire_expansion = (useful > 0).then(|| wire as f64 / useful as f64);
    let refusal_rate = failures as f64 / attempted as f64;
    let l = &case.limits;
    // Missing goodput/expansion never qualifies idle/cancel as delivery ready.
    let admitted = p95_us <= l.max_p95_us
        && p99_us <= l.max_p99_us
        && useful_bytes_per_second >= l.min_useful_bytes_per_second
        && wire_expansion.is_some_and(|e| e <= l.max_wire_expansion)
        && failures * 1000 <= attempted * u64::from(l.max_refusal_permille)
        && samples.iter().all(|s| {
            s.cpu_us.unwrap() <= l.max_cpu_us_per_batch
                && s.process_peak_rss_bytes.unwrap() <= l.max_process_peak_rss_bytes
        });
    Ok(ChannelLoadReport {
        schema: "aegis-local-channel-load-v1",
        scope: "local_duplex_no_tls_no_capture",
        cpu_scope: "process_user_plus_system_delta_per_batch",
        rss_scope: "process_lifetime_high_water_bytes",
        declared_case: case,
        samples,
        p95_us,
        p99_us,
        useful_bytes_per_second,
        wire_expansion,
        refusal_rate,
        admitted,
    })
}

/// Native measurements, never a timeout or an allocation estimate.
#[cfg(unix)]
fn resources() -> io::Result<(u64, u64)> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: writable rusage, initialized by a successful getrusage call.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success above initialized usage.
    let usage = unsafe { usage.assume_init() };
    let micros = |t: libc::timeval| -> io::Result<u64> {
        u64::try_from(t.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000))
            .and_then(|s| u64::try_from(t.tv_usec).ok().and_then(|u| s.checked_add(u)))
            .ok_or_else(refused)
    };
    let cpu = micros(usage.ru_utime)?
        .checked_add(micros(usage.ru_stime)?)
        .ok_or_else(refused)?;
    let rss = u64::try_from(usage.ru_maxrss).map_err(|_| refused())?;
    // Darwin uses bytes; Linux and the other supported Unix hosts use KiB.
    let rss = if cfg!(target_os = "macos") {
        rss
    } else {
        rss.checked_mul(1024).ok_or_else(refused)?
    };
    Ok((cpu, rss))
}

#[cfg(not(unix))]
fn resources() -> io::Result<(u64, u64)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native CPU/RSS measurement unavailable",
    ))
}

struct Wire<S> {
    inner: S,
    bytes: Arc<AtomicU64>,
}
impl<S: AsyncRead + Unpin> AsyncRead for Wire<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Wire<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            self.bytes.fetch_add(*n as u64, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn transfer<S: AsyncRead + AsyncWrite + Unpin>(
    left: &mut S,
    right: &mut S,
    case: &ChannelLoadCase,
    useful: &AtomicU64,
) -> io::Result<()> {
    tokio::time::sleep(Duration::from_millis(case.idle_ms)).await;
    if case.cancel {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "declared stream cancellation",
        ));
    }
    let input = vec![0x5a; case.read_bytes];
    let mut output = vec![0; case.read_bytes];
    for _ in 0..case.records {
        tokio::try_join!(left.write_all(&input), async {
            tokio::time::sleep(Duration::from_millis(case.peer_delay_ms)).await;
            right.read_exact(&mut output).await.map(|_| ())
        })?;
        if input != output {
            return Err(refused());
        }
        useful.fetch_add(input.len() as u64, Ordering::Relaxed);
    }
    // Both directions must emit/consume END; account it even on idle sessions.
    tokio::try_join!(left.shutdown(), right.shutdown())?;
    let mut a = [0; 1];
    let mut b = [0; 1];
    let (a, b) = tokio::try_join!(left.read(&mut a), right.read(&mut b))?;
    if a != 0 || b != 0 {
        return Err(refused());
    }
    Ok(())
}

async fn trial(
    case: &ChannelLoadCase,
    wire: Arc<AtomicU64>,
    useful: Arc<AtomicU64>,
    end: Instant,
) -> io::Result<()> {
    // Deliberately memory-only: never opens sockets or substitutes for TLS custody.
    let (a, b) = tokio::io::duplex(4096);
    let a = Wire {
        inner: a,
        bytes: wire.clone(),
    };
    let b = Wire {
        inner: b,
        bytes: wire,
    };
    match &case.channel {
        Channel::Adaptive { settings } => {
            let p = adaptive::prepare(settings.clone(), end).await?;
            let mut a = adaptive::attach_authenticated(a, p.clone(), end)?;
            let mut b = adaptive::attach_authenticated(b, p, end)?;
            transfer(&mut a, &mut b, case, &useful).await?;
            tokio::try_join!(a.finish(), b.finish())?;
        }
        Channel::Liu { settings } => {
            let p = liu::prepare(settings.clone(), end).await?;
            let q = liu::prepare(settings.clone(), end).await?;
            let context = settings.policy_context()?;
            // Synthetic, local-only material, not exported TLS keying material.
            let mut a =
                liu::attach_authenticated(a, p, context.clone(), [7; 32].into(), true, end)?;
            let mut b = liu::attach_authenticated(b, q, context, [7; 32].into(), false, end)?;
            transfer(&mut a, &mut b, case, &useful).await?;
            tokio::try_join!(a.finish(), b.finish())?;
        }
    }
    Ok(())
}

async fn measure(case: ChannelLoadCase) -> io::Result<ChannelLoadReport> {
    case.validate()?; // freeze and validate thresholds before any measurement
    tokio::task::spawn_blocking(move || measure_batches(case))
        .await
        .map_err(io::Error::other)?
}

fn measure_batches(case: ChannelLoadCase) -> io::Result<ChannelLoadReport> {
    let mut samples = Vec::with_capacity(case.samples);
    for _ in 0..case.samples {
        let (before_cpu, _) = resources()?;
        let start = Instant::now();
        let wire = Arc::new(AtomicU64::new(0));
        let useful = Arc::new(AtomicU64::new(0));
        // Own and drain the runtime, including cancelled blocking optimizers,
        // BEFORE sampling CPU/RSS. Never treat caller cancellation as worker exit.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        let (latencies, failures) = runtime.block_on(async {
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..case.concurrent {
                let case = case.clone();
                let wire = wire.clone();
                let useful = useful.clone();
                tasks.spawn(async move {
                    let start = Instant::now();
                    let end = start + Duration::from_millis(case.deadline_ms);
                    let result = timeout_at(end, trial(&case, wire, useful, end)).await;
                    (
                        start.elapsed().as_micros() as u64,
                        !matches!(result, Ok(Ok(()))),
                    )
                });
            }
            let mut latencies = Vec::new();
            let mut failures = 0;
            while let Some(result) = tasks.join_next().await {
                let (latency, failed) = result.map_err(io::Error::other)?;
                latencies.push(latency);
                failures += u64::from(failed);
            }
            Ok::<_, io::Error>((latencies, failures))
        })?;
        drop(runtime);
        let (after_cpu, rss) = resources()?;
        samples.push(Sample {
            wall_us: (start.elapsed().as_micros() as u64).max(1),
            cpu_us: Some(after_cpu.checked_sub(before_cpu).ok_or_else(refused)?),
            process_peak_rss_bytes: Some(rss),
            latency_us: latencies,
            useful_bytes: useful.load(Ordering::Relaxed),
            wire_bytes: Some(wire.load(Ordering::Relaxed)),
            attempted: case.concurrent as u64,
            refused: failures,
        });
    }
    receipt(case, samples)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let mut bytes = Vec::new();
    let input = std::fs::File::open(args.config_json)?;
    if !input.metadata()?.is_file() {
        return Err(refused().into());
    }
    input.take(65_537).read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 {
        return Err(refused().into());
    }
    let case: ChannelLoadCase = serde_json::from_slice(&bytes)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let report = runtime.block_on(measure(case))?;
    drop(runtime);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(args.output_json)?;
    serde_json::to_writer_pretty(&mut file, &report)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    if !report.admitted {
        return Err("declared local channel budgets not met (receipt retained)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> ChannelLoadCase {
        ChannelLoadCase {
            channel: Channel::Liu {
                settings: liu::LiuSettings {
                    class_weights: vec![1],
                    client_to_server_counts: vec![vec![1, 1]],
                    server_to_client_counts: vec![vec![1, 1]],
                    target_classes: vec![],
                    unmatched_traffic_class: Some(0),
                    policy_ack_class: 0,
                    distortion_microunits: 0,
                    optimizer_iterations: 2000,
                    optimizer_gap_millibits: 1,
                    optimizer_timeout_ms: 3000,
                    buffer_bytes: 1024,
                    wire_batch_bytes: 1024,
                    max_wire_bytes: 100_000,
                    io_timeout_ms: 300,
                    session_timeout_ms: 3000,
                    max_queue_delay_ms: 400_000,
                },
            },
            samples: 1,
            concurrent: 1,
            read_bytes: 1,
            records: 2,
            peer_delay_ms: 0,
            idle_ms: 0,
            cancel: false,
            deadline_ms: 3000,
            limits: DeclaredLimits {
                max_cpu_us_per_batch: 10_000_000,
                max_process_peak_rss_bytes: 2_000_000_000,
                max_p95_us: 10_000_000,
                max_p99_us: 10_000_000,
                min_useful_bytes_per_second: 0.0,
                max_wire_expansion: 1000.0,
                max_refusal_permille: 0,
            },
        }
    }

    #[test]
    fn load_receipt_without_tail_latency_rss_and_wire_overhead_refuses() {
        let complete = Sample {
            wall_us: 100,
            cpu_us: Some(20),
            process_peak_rss_bytes: Some(4096),
            latency_us: vec![10, 100],
            useful_bytes: 2,
            wire_bytes: Some(322), // two one-byte Liu records + two 80-byte ENDs
            attempted: 2,
            refused: 0,
        };
        assert!(validate_sample(&complete).is_ok());
        for field in 0..4 {
            let mut missing = complete.clone();
            match field {
                0 => missing.cpu_us = None,
                1 => missing.process_peak_rss_bytes = None,
                2 => missing.latency_us.clear(),
                _ => missing.wire_bytes = None,
            }
            assert!(validate_sample(&missing).is_err(), "missing field {field}");
        }
    }

    #[test]
    fn predeclared_cpu_rss_tail_goodput_expansion_and_refusal_budgets_each_gate() {
        let sample = Sample {
            wall_us: 100,
            cpu_us: Some(20),
            process_peak_rss_bytes: Some(4096),
            latency_us: vec![100],
            useful_bytes: 2,
            wire_bytes: Some(322),
            attempted: 1,
            refused: 0,
        };
        assert!(receipt(case(), vec![sample.clone()]).unwrap().admitted);
        for field in 0..7 {
            let mut c = case();
            let mut s = sample.clone();
            match field {
                0 => c.limits.max_cpu_us_per_batch = 19,
                1 => c.limits.max_process_peak_rss_bytes = 4095,
                2 => {
                    c.limits.max_p95_us = 99;
                }
                3 => {
                    c.limits.max_p95_us = 99;
                    c.limits.max_p99_us = 99;
                }
                4 => c.limits.min_useful_bytes_per_second = 20_001.0,
                5 => c.limits.max_wire_expansion = 160.0,
                _ => s.refused = 1,
            }
            assert!(!receipt(c, vec![s]).unwrap().admitted, "budget {field}");
        }
        assert_eq!(percentile(&(1..=100).collect::<Vec<_>>(), 95), 95);
        assert_eq!(percentile(&(1..=100).collect::<Vec<_>>(), 99), 99);
        let mut invalid = case();
        invalid.concurrent = 38;
        assert!(invalid.validate().is_err());
        let mut json = serde_json::to_value(case()).unwrap();
        json["limits"]["max_cpu_us_per_batch"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<ChannelLoadCase>(json).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn liu_short_long_slow_idle_cancel_and_concurrent_workloads_count_real_wire() {
        for (bytes, delay, idle, cancel, concurrent) in [
            (1, 0, 0, false, 1),
            (2, 1, 2, false, 1),
            (1, 0, 0, false, 37),
            (1, 0, 0, true, 1),
        ] {
            let mut c = case();
            c.read_bytes = bytes;
            c.peer_delay_ms = delay;
            c.idle_ms = idle;
            c.cancel = cancel;
            c.concurrent = concurrent;
            let report = measure(c).await.unwrap();
            let s = &report.samples[0];
            if cancel {
                assert_eq!(s.refused, 1);
                assert!(!report.admitted);
            } else {
                if concurrent == 1 {
                    assert_eq!(s.refused, 0);
                }
                let completed = concurrent as u64 - s.refused;
                assert!(completed > 0);
                assert_eq!(s.useful_bytes, (bytes * 2) as u64 * completed);
                // One data record per acknowledged read; includes 80 bytes
                // per record AND both 80-byte END records, not just padded bodies.
                assert_eq!(
                    s.wire_bytes,
                    Some(((80 + bytes) * 2 + 160) as u64 * completed)
                );
                // Admission is real: a burst may overflow 4+32 before workers
                // finish. Do not erase those failures or widen the declared gate.
                assert_eq!(report.admitted, s.refused == 0);
            }
            assert!(s.cpu_us.is_some());
            assert!(s.process_peak_rss_bytes.unwrap() > 0);
        }
        let mut c = case();
        c.records = 0;
        c.idle_ms = 5;
        let report = measure(c).await.unwrap();
        assert_eq!(report.samples[0].wire_bytes, Some(160));
        assert_eq!(report.wire_expansion, None);
        assert!(!report.admitted);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adaptive_unchanged_rate_distortion_kernel_is_measured() {
        let mut c = case();
        c.channel = Channel::Adaptive {
            settings: adaptive::AdaptiveSettings {
                objective: None,
                joint_counts: vec![vec![10, 0], vec![0, 10]],
                length_bin_upper: vec![1, 2],
                actions: vec![
                    adaptive::Action {
                        padded_bytes: 1,
                        delay_ms: 0,
                    },
                    adaptive::Action {
                        padded_bytes: 2,
                        delay_ms: 0,
                    },
                ],
                delay_cost_per_ms: 0,
                cost_budget: 2,
                optimizer_iterations: 1000,
                optimizer_gap_millibits: 1,
                optimizer_timeout_ms: 3000,
                buffer_bytes: 64,
                max_wire_bytes: 100_000,
                io_timeout_ms: 300,
                session_timeout_ms: 3000,
                max_queue_delay_ms: 30_000,
            },
        };
        let report = measure(c).await.unwrap();
        assert!(report.admitted);
        assert_eq!(report.samples[0].useful_bytes, 2);
        assert!(report.samples[0].wire_bytes.unwrap() >= 322);
    }
}
