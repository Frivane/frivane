//! Opt-in QA executable; not shipped, no production startup/network path.
#[cfg(target_os = "linux")]
mod capture;
mod common;
mod plan;
mod quic;
#[cfg(test)]
mod tests;
mod tls;

#[path = "../../../../aegis-provision/src/qa_binary_marker.rs"]
mod qa_marker;

use clap::{Parser, Subcommand};
use common::{json, need, sha, Result};
use plan::{Build, Go, Plan, Target};
use std::path::{Path, PathBuf};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    Admit {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        plan_sha256: String,
        #[arg(long)]
        go: PathBuf,
        #[arg(long)]
        go_sha256: String,
    },
    Worker {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        plan_sha256: String,
        #[arg(long)]
        go: PathBuf,
        #[arg(long)]
        go_sha256: String,
    },
    Compare {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        plan_sha256: String,
        #[arg(long)]
        capture: PathBuf,
    },
}

fn load(path: &Path, pin: &str) -> Result<Plan> {
    let raw = plan::Pin {
        path: path.to_path_buf(),
        sha256: pin.into(),
    }
    .bytes(32768)?;
    json(&raw)
}

fn executable(pin: &plan::Pin) -> Result<()> {
    let raw = pin.bytes(512 * 1024 * 1024)?;
    need(
        raw.len() >= 64 && raw[..7] == [127, 69, 76, 70, 2, 1, 1] && raw[18..20] == [62, 0],
        "linux64_elf",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        need(
            pin.path.metadata()?.mode() & 0o111 != 0,
            "elf_not_executable",
        )?;
    }
    Ok(())
}

fn admit(path: &Path, pin: &str, go_path: &Path, go_pin: &str) -> Result<()> {
    let plan = load(path, pin)?;
    let raw = common::read(go_path, 16384)?;
    need(sha(&raw) == go_pin, "go_digest")?;
    let go: Go = json(&raw)?;
    let target: Target = json(&plan.target.bytes(16384)?)?;
    let build: Build = json(&plan.build.bytes(16384)?)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(std::io::Error::other)?
        .as_secs();
    plan::validate(&plan, &target, &build, &go, pin, now)?;
    need(
        option_env!("AEGIS_RESEARCH_SOURCE_COMMIT") == Some(plan.source_commit.as_str())
            && option_env!("AEGIS_RESEARCH_SOURCE_DIRTY") == Some("clean"),
        "observer_source_stamp",
    )?;
    plan::private_job(&plan.job_root, true)?;
    for source in [&plan.wrapper, &plan.adapter, &plan.provenance] {
        source.bytes(256 * 1024)?;
    }
    plan.source_archive.bytes(512 * 1024 * 1024)?;
    executable(&plan.client)?;
    executable(&plan.observer)?;
    need(
        std::env::current_exe()?.canonicalize()? == plan.observer.path,
        "observer_image_path",
    )?;
    plan.reference_tcp.bytes(65536)?;
    plan.reference_quic.bytes(256 * 1024)?;
    plan::reference(&plan)?;
    // Tombstone precedes any namespace/actor. Refusal consumes the run, no retries.
    common::write_json(
        &plan.job_root.join("admitted.json"),
        &serde_json::json!({
            "schema":"aegis_client_wire_admission_v1", "plan_sha256":pin, "go_sha256":go_pin,
            "source_commit":plan.source_commit, "client_sha256":plan.client.sha256,
            "observer_sha256":plan.observer.sha256, "build_sha256":plan.build.sha256,
            "reference_tcp_sha256":plan.reference_tcp.sha256, "reference_quic_sha256":plan.reference_quic.sha256,
            "qualified":false, "installed":false, "independent_pcap":false
        }),
    )
}

fn run(cli: Cli) -> Result<()> {
    need(cfg!(unix), "unix_only")?;
    match cli.command {
        Action::Admit {
            plan,
            plan_sha256,
            go,
            go_sha256,
        } => admit(&plan, &plan_sha256, &go, &go_sha256),
        Action::Worker {
            plan,
            plan_sha256,
            go,
            go_sha256,
        } => {
            #[cfg(target_os = "linux")]
            {
                capture::worker(&load(&plan, &plan_sha256)?, &plan_sha256, &go, &go_sha256)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (plan, plan_sha256, go, go_sha256);
                Err(std::io::Error::other("linux_only"))
            }
        }
        Action::Compare {
            plan,
            plan_sha256,
            capture,
        } => compare(&load(&plan, &plan_sha256)?, &plan_sha256, &capture),
    }
}

fn capture_identity(plan: &Plan, pin: &str, directory: &Path) -> Result<capture_format::Capture> {
    plan::private_job(directory, false)?;
    plan::reference(plan)?;
    let receipt: capture_format::Capture =
        json(&common::read(&directory.join("capture.json"), 16384)?)?;
    need(
        receipt.plan_sha256 == pin
            && receipt.client_sha256 == plan.client.sha256
            && receipt.observer_sha256 == plan.observer.sha256
            && receipt.source_commit == plan.source_commit
            && receipt.kernel_image_verified_at_exec_start
            && receipt.pid > 1
            && receipt.start_ticks > 0,
        "capture_identity",
    )?;
    need((4300..=6100).contains(&receipt.window_ms), "capture_window")?;
    need(
        receipt.namespace_inodes.iter().all(|n| *n > 0),
        "namespace_receipt",
    )?;
    for address in [&receipt.receiver, &receipt.peer] {
        let addr: std::net::SocketAddr = address
            .parse()
            .map_err(|_| std::io::Error::other("capture_tuple"))?;
        need(
            addr.ip().is_ipv4() && addr.ip().is_loopback() && addr.port() > 0,
            "capture_tuple",
        )?;
    }
    Ok(receipt)
}

fn compare(plan: &Plan, pin: &str, directory: &Path) -> Result<()> {
    let receipt = capture_identity(plan, pin, directory)?;
    let target: Target = json(&plan.target.bytes(16384)?)?;
    let report = if target.actor.is_tcp() {
        let raw = common::read(&directory.join("tcp.bin"), 65536)?;
        need(receipt.raw_sha256 == sha(&raw), "capture_raw_binding")?;
        tls::compare(&plan.reference_tcp.bytes(65536)?, &raw)?;
        serde_json::json!({"tcp_full_hello_compared":true})
    } else {
        let reference = quic::framed(&plan.reference_quic.bytes(256 * 1024)?)?
            .iter()
            .map(|b| quic::decode(b))
            .collect::<Result<Vec<_>>>()?;
        let reference_hello = quic::shape(&reference)?;
        let raw = common::read(&directory.join("quic.bin"), 256 * 1024)?;
        let packets = quic::framed(&raw)?
            .iter()
            .map(|b| quic::decode(b))
            .collect::<Result<Vec<_>>>()?;
        need(packets.len() >= 2, "missing_original_flight")?;
        let observed_hello = quic::shape(&packets[..2])?;
        quic::hello_family(&reference_hello, &observed_hello)?;
        let mut original = Vec::new();
        for packet in quic::framed(&raw)?.iter().take(2) {
            original.extend((packet.len() as u16).to_be_bytes());
            original.extend(packet);
        }
        common::write(&directory.join("first-flight.bin"), &original)?;
        common::write_json(
            &directory.join("first-flight.json"),
            &serde_json::json!({
            "parent_trace_sha256":sha(&raw),"first_flight_sha256":sha(&original),"packet_numbers":[1,2]}),
        )?;
        let ledger: capture_format::Ledger =
            json(&common::read(&directory.join("timing.json"), 65536)?)?;
        need(
            ledger.raw_sha256 == sha(&raw) && receipt.raw_sha256 == sha(&raw),
            "ledger_trace_binding",
        )?;
        quic::timing(&packets, &ledger.times_ms, ledger.ended_ms)?;
        serde_json::json!({"initial_family_compared":true,"silent_peer_timing_compared":true,
            "quic_hello_core_family_compared":true,"transport_parameters_compared":false,
            "quic_hello_bytes_equal":false,"close_parity_proven":false})
    };
    common::write_json(
        &directory.join("comparison.json"),
        &serde_json::json!({
            "observed":"aegis-client", "run_id":plan.run_id, "source_commit":plan.source_commit,
            "reference_version":plan::REFERENCE_VERSION, "comparison":report,
            "qualified":false,"registered":false,"installed":false,"independent_pcap":false,
            "chrome_like_quic_on_this_carrier":false
        }),
    )
}

mod capture_format {
    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Ledger {
        pub raw_sha256: String,
        pub times_ms: Vec<u64>,
        pub ended_ms: u64,
    }
    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Capture {
        pub plan_sha256: String,
        pub source_commit: String,
        pub client_sha256: String,
        pub observer_sha256: String,
        pub raw_sha256: String,
        pub kernel_image_verified_at_exec_start: bool,
        pub pid: u32,
        pub start_ticks: u64,
        pub receiver: String,
        pub peer: String,
        pub window_ms: u64,
        pub namespace_inodes: [u64; 6],
    }
}

fn main() {
    assert!(qa_marker::contains_qa_wire(std::hint::black_box(
        b"\0AEGIS_QA_CLIENT_WIRE_ONLY_V1\0"
    )));
    let cli = Cli::parse();
    let (directory, stage) = match &cli.command {
        Action::Admit {
            plan, plan_sha256, ..
        } => (load(plan, plan_sha256).ok().map(|p| p.job_root), "admit"),
        Action::Worker { .. } => (Some(PathBuf::from("/output")), "collect"),
        Action::Compare { capture, .. } => (Some(capture.clone()), "compare"),
    };
    if let Err(error) = run(cli) {
        if let Some(path) = directory.filter(|p| cfg!(unix) && plan::private_job(p, false).is_ok())
        {
            let _ = common::write_json(
                &path.join(format!("refusal-rust-{stage}.json")),
                &serde_json::json!({"step":stage,"reason":error.to_string(),"qualified":false}),
            );
        }
        eprintln!("{{\"status\":\"client_wire_refused\",\"qualified\":false}}");
        std::process::exit(1);
    }
}
