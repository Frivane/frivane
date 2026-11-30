//! Rust-only validator/exporter for actual inner-read calibration receipts.
//! It never infers read lengths from PCAP or claims installed capture evidence.
use aegis_core::{
    carrier_runtime::PrivacySettings, traffic_privacy::channel_calibration::CalibrationArtifact,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    profile: PrivacySettings,
    artifact: CalibrationArtifact,
}

pub fn run(input: &Path, binary: &Path, output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(1_048_577)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err("calibration input exceeds 1 MiB".into());
    }
    let input: Input = serde_json::from_slice(&bytes)?;
    let mut file = std::fs::File::open(binary)?;
    let length = file.metadata()?.len();
    if !file.metadata()?.is_file() || length == 0 || length > 1_073_741_824 {
        return Err("calibration binary must be a regular file of at most 1 GiB".into());
    }
    let mut h = Sha256::new();
    let mut buffer = [0; 65536];
    let mut read = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > length {
            return Err("calibration binary changed while reading".into());
        }
        h.update(&buffer[..n]);
    }
    let actual: [u8; 32] = h.finalize().into();
    if read != length || actual != input.artifact.binary_sha256 {
        return Err("calibration binary hash mismatch".into());
    }
    let validation = input.profile.validate_calibration(&input.artifact)?;
    let report = serde_json::json!({"scope":"inner_runtime_read_bins", "validation":validation,
        "artifact":input.artifact, "binary_execution_attested":false,
        "operator_class_labels_verified":false});
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.open(output)?;
    serde_json::to_writer_pretty(&mut output, &report)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    Ok(())
}
