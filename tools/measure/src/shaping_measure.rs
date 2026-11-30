//! Native local load owner for A-7. Synthetic input -> authenticated finite
//! sender -> local sink, NOT TLS/Internet/installed evidence. No sockets or logs
//! in the slot path. One private aggregate per task, including failed attempts.
use aegis_core::traffic_privacy::{
    bittraps::{BitTrapsConfig, BitTrapsMaterial, BitTrapsSession},
    netshaper::{NetShaperMaterial, NetShaperProfile, NetShaperSession},
    shaping_observation::{LocalShapingObserver, Metric, Snapshot},
};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf, time::Duration};
use tokio::{task::JoinSet, time::Instant};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    config_json: PathBuf,
    #[arg(long)]
    output_json: PathBuf,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Profile {
    BitTraps { profile: BitTrapsConfig },
    NetShaper { profile: NetShaperProfile },
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Case {
    profile: Profile,
    concurrent: usize,
    input_bytes: usize,
    /// Public deadline is never extended for instrumentation or failure.
    deadline_ms: u64,
    limits: Limits,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    max_p99_lateness_ns: u64,
    max_p99_write_stall_ns: u64,
    max_process_peak_rss_bytes: u64,
    max_process_cpu_us: u64,
    min_local_goodput_bytes_per_second: u64,
    max_refusal_permille: u16,
}
impl Case {
    fn validate(&self) -> io::Result<()> {
        if !(1..=256).contains(&self.concurrent)
            || self.input_bytes > 1_048_576
            || !(1..=120_000).contains(&self.deadline_ms)
            || self.limits.max_refusal_permille > 1000
            || self.limits.max_process_peak_rss_bytes == 0
            || self.limits.max_process_cpu_us == 0
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[derive(Serialize)]
struct Report {
    scope: &'static str,
    platform: &'static str,
    case: Case,
    wall_ns: u64,
    process_cpu_us: u64,
    process_lifetime_peak_rss_bytes: u64,
    attempts: Vec<Snapshot>,
    /// Send errors or finite epochs that cannot end the stream (tail/no EOF).
    failures: usize,
    local_goodput_bytes_per_second: u64,
    within_declared_limits: bool,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid local shaping measurement",
    )
}

fn require_drained(pending_bytes: usize, input_eof_observed: bool) -> io::Result<()> {
    if pending_bytes != 0 || !input_eof_observed {
        return Err(io::Error::other("local finite epoch did not drain input"));
    }
    Ok(())
}

// Run in a fresh process. This covers the WHOLE process, including task/input/
// ciphertext/runtime allocations, not merely the secret FIFO or an estimated cap.
#[cfg(unix)]
fn resources() -> io::Result<(u64, u64)> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: successful getrusage initializes the writable output.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: checked success above.
    let usage = unsafe { usage.assume_init() };
    let micros = |t: libc::timeval| -> io::Result<u64> {
        u64::try_from(t.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000))
            .and_then(|s| u64::try_from(t.tv_usec).ok().and_then(|u| s.checked_add(u)))
            .ok_or_else(invalid)
    };
    let cpu = micros(usage.ru_utime)?
        .checked_add(micros(usage.ru_stime)?)
        .ok_or_else(invalid)?;
    let rss = u64::try_from(usage.ru_maxrss).map_err(|_| invalid())?;
    Ok((
        cpu,
        if cfg!(target_os = "macos") {
            rss
        } else {
            rss.checked_mul(1024).ok_or_else(invalid)?
        },
    ))
}
#[cfg(windows)]
fn resources() -> io::Result<(u64, u64)> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetCurrentProcess, GetProcessTimes},
        },
    };
    // SAFETY: current-process pseudo handle and writable, sized native outputs.
    unsafe {
        let process = GetCurrentProcess();
        let mut created: FILETIME = std::mem::zeroed();
        let mut exited: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        let mut memory: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        let size = std::mem::size_of_val(&memory) as u32;
        memory.cb = size;
        if GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) == 0
            || GetProcessMemoryInfo(process, &mut memory, size) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
        Ok((
            ticks(kernel).checked_add(ticks(user)).ok_or_else(invalid)? / 10,
            memory.PeakWorkingSetSize as u64,
        ))
    }
}
#[cfg(not(any(unix, windows)))]
fn resources() -> io::Result<(u64, u64)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native resources unavailable",
    ))
}

async fn run(case: Case) -> io::Result<Report> {
    case.validate()?;
    let (cpu_before, _) = resources()?;
    let start = Instant::now();
    let mut tasks = JoinSet::new();
    for _ in 0..case.concurrent {
        let profile = case.profile.clone();
        let input_bytes = case.input_bytes;
        let deadline = start + Duration::from_millis(case.deadline_ms);
        tasks.spawn(async move {
            let observer = LocalShapingObserver::default();
            // Fresh per-attempt material; no fixed benchmark nonce/key reuse.
            let mut seed = [0; 32];
            let mut prefix = [0; 8];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
                .map_err(|_| invalid())?;
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut prefix)
                .map_err(|_| invalid())?;
            let input = vec![0u8; input_bytes];
            let result = match profile {
                Profile::BitTraps { profile } => BitTrapsSession::new(
                    profile,
                    BitTrapsMaterial::from_preprovisioned(seed.into()),
                )?
                .with_local_observer(observer.clone())
                .send(input.as_slice(), tokio::io::sink(), deadline)
                .await
                .and_then(|sent| require_drained(sent.pending_bytes, sent.input_eof_observed)),
                Profile::NetShaper { profile } => NetShaperSession::new(
                    profile,
                    NetShaperMaterial::from_preprovisioned(seed.into(), prefix),
                )
                .with_local_observer(observer.clone())
                .send(input.as_slice(), tokio::io::sink(), deadline)
                .await
                .and_then(|sent| require_drained(sent.pending_bytes, sent.input_eof_observed)),
            };
            Ok::<_, io::Error>((observer.snapshot(), result.is_err()))
        });
    }
    let mut attempts = Vec::with_capacity(case.concurrent);
    let mut failures = 0;
    while let Some(result) = tasks.join_next().await {
        // A panic/entropy failure cannot be discarded as a successful subset.
        let (snapshot, failed) =
            result.map_err(|_| io::Error::other("measurement worker failed"))??;
        failures += usize::from(failed);
        attempts.push(snapshot);
    }
    let wall_ns = start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
    let (cpu_after, rss) = resources()?;
    let cpu = cpu_after.checked_sub(cpu_before).ok_or_else(invalid)?;
    let useful: u64 = attempts
        .iter()
        .map(|s| s.metrics[Metric::UsefulBytes as usize].sum)
        .sum();
    let goodput = (u128::from(useful) * 1_000_000_000 / u128::from(wall_ns.max(1)))
        .min(u128::from(u64::MAX)) as u64;
    let within = qualifies(&case, &attempts, failures, cpu, rss, goodput);
    Ok(Report { scope: "synthetic_local_sink_no_tls_no_external_capture; quantiles_log2_upper_bounds; CPU_process_delta; RSS_process_lifetime_peak", platform: std::env::consts::OS,
        case, wall_ns, process_cpu_us: cpu, process_lifetime_peak_rss_bytes: rss, attempts, failures,
        local_goodput_bytes_per_second: goodput, within_declared_limits: within })
}
fn qualifies(
    case: &Case,
    attempts: &[Snapshot],
    failures: usize,
    cpu: u64,
    rss: u64,
    goodput: u64,
) -> bool {
    let l = &case.limits;
    attempts.len() == case.concurrent
        && rss > 0
        && rss <= l.max_process_peak_rss_bytes
        && cpu <= l.max_process_cpu_us
        && goodput >= l.min_local_goodput_bytes_per_second
        && failures * 1000 <= case.concurrent * usize::from(l.max_refusal_permille)
        && attempts.iter().all(|s| {
            s.dropped_samples == 0
                && s.metrics[Metric::AttemptNs as usize].count == 1
                && s.metrics[Metric::LatenessNs as usize].p99 <= l.max_p99_lateness_ns
                && s.metrics[Metric::WriteStallNs as usize].p99 <= l.max_p99_write_stall_ns
        })
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if std::fs::metadata(&args.config_json)?.len() > 65_536 {
        return Err(invalid().into());
    }
    let case: Case = serde_json::from_slice(&std::fs::read(args.config_json)?)?;
    let report = run(case).await?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.open(args.output_json)?;
    use std::io::Write;
    output.write_all(&serde_json::to_vec_pretty(&report)?)?;
    if !report.within_declared_limits {
        return Err(io::Error::other("declared local measurement limits exceeded").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn case() -> Case {
        Case {
            profile: Profile::BitTraps {
                profile: BitTrapsConfig::new(
                    2,
                    Duration::from_millis(20),
                    Duration::from_millis(20),
                    8,
                    vec![(8, 1)],
                )
                .unwrap(),
            },
            concurrent: 2,
            input_bytes: 5,
            deadline_ms: 1000,
            limits: Limits {
                max_p99_lateness_ns: 100_000_000,
                max_p99_write_stall_ns: 100_000_000,
                max_process_peak_rss_bytes: u64::MAX,
                max_process_cpu_us: u64::MAX,
                min_local_goodput_bytes_per_second: 0,
                max_refusal_permille: 1000,
            },
        }
    }
    #[tokio::test]
    async fn native_load_keeps_every_attempt_and_measures_whole_process() {
        let r = run(case()).await.unwrap();
        assert_eq!(r.attempts.len(), 2);
        assert!(r.process_lifetime_peak_rss_bytes > 0);
        assert!(r.within_declared_limits);
    }
    #[tokio::test(start_paused = true)]
    async fn finite_epoch_without_source_eof_is_not_a_successful_stream() {
        for profile in [
            case().profile,
            Profile::NetShaper {
                profile: NetShaperProfile::new(
                    2,
                    Duration::from_millis(20),
                    Duration::from_millis(40),
                    Duration::from_millis(20),
                    8,
                    8,
                    8,
                    3,
                    2,
                )
                .unwrap(),
            },
        ] {
            let mut c = case();
            c.profile = profile;
            c.input_bytes = 32;
            c.limits.max_refusal_permille = 0;
            let r = run(c).await.unwrap();
            assert_eq!(r.attempts.len(), 2);
            assert_eq!(r.failures, 2);
            assert!(!r.within_declared_limits);
        }
        assert!(require_drained(1, true).is_err());
        assert!(require_drained(0, false).is_err());
        assert!(require_drained(0, true).is_ok());
    }
    #[test]
    fn bounded_load_and_predeclared_limits_refuse_incomplete_or_excess_resources() {
        let mut c = case();
        c.concurrent = 257;
        assert!(c.validate().is_err());
        c.concurrent = 1;
        let o = LocalShapingObserver::default();
        o.record(Metric::AttemptNs, 1);
        let s = [o.snapshot()];
        assert!(qualifies(&c, &s, 0, 1, 1, 0));
        assert!(!qualifies(&c, &[], 0, 1, 1, 0));
        c.limits.max_process_peak_rss_bytes = 1;
        assert!(!qualifies(&c, &s, 0, 1, 2, 0));
        c.limits.max_process_cpu_us = 1;
        assert!(!qualifies(&c, &s, 0, 2, 1, 0));
        c.limits.max_refusal_permille = 0;
        assert!(!qualifies(&c, &s, 1, 1, 1, 0));
    }
}
