use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::error::{ErrorCode, ProvisionError};
use crate::text::Lang;

pub struct EnrollRequest {
    pub client_bin: PathBuf,
    pub bundle_dir: PathBuf,
    pub identity_dir: PathBuf,
    pub config_dir: PathBuf,
    pub invitation: PathBuf,
    pub device_id: String,
    pub lang: Lang,
}

pub fn enroll_local(request: &EnrollRequest) -> Result<(), ProvisionError> {
    if !crate::profile::device_id_ok(&request.device_id) {
        return Err(ProvisionError::new(
            ErrorCode::EnrollFailed,
            "device-id",
            request.lang,
        ));
    }
    fs::create_dir_all(&request.identity_dir)
        .map_err(|_| ProvisionError::new(ErrorCode::EnrollFailed, "identity", request.lang))?;
    fs::create_dir_all(&request.config_dir)
        .map_err(|_| ProvisionError::new(ErrorCode::EnrollFailed, "config", request.lang))?;
    let device_ca = request.bundle_dir.join("device-ca.pem");
    run(
        &request.client_bin,
        &[
            "device",
            "prepare",
            "--device-id",
            &request.device_id,
            "--identity-dir",
            request.identity_dir.to_str().unwrap_or(""),
            "--device-ca",
            device_ca.to_str().unwrap_or(""),
        ],
        request.lang,
    )?;
    run(
        &request.client_bin,
        &[
            "device",
            "bundle-inspect",
            "--bundle-dir",
            path_arg(&request.bundle_dir),
            "--identity-dir",
            path_arg(&request.identity_dir),
            "--json",
        ],
        request.lang,
    )?;
    let mut redeemed = false;
    for attempt in 0..3 {
        let output = command_output(
            &request.client_bin,
            &[
                "device",
                "redeem",
                "--identity-dir",
                path_arg(&request.identity_dir),
                "--bundle-dir",
                path_arg(&request.bundle_dir),
                "--invitation-file",
                path_arg(&request.invitation),
            ],
        )?;
        if output.status.success() {
            redeemed = true;
            break;
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains("rerun to resume") || attempt == 2 {
            return Err(ProvisionError::new(
                ErrorCode::EnrollFailed,
                "redeem",
                request.lang,
            ));
        }
        thread::sleep(Duration::from_secs(2));
    }
    if !redeemed {
        return Err(ProvisionError::new(
            ErrorCode::EnrollFailed,
            "redeem",
            request.lang,
        ));
    }
    run(
        &request.client_bin,
        &[
            "device",
            "bundle-render",
            "--bundle-dir",
            path_arg(&request.bundle_dir),
            "--identity-dir",
            path_arg(&request.identity_dir),
            "--config-dir",
            path_arg(&request.config_dir),
            "--output",
            path_arg(&request.config_dir.join("client.toml")),
        ],
        request.lang,
    )?;
    for (source, dest) in [("outer-ca.pem", "ca.pem"), ("inner-ca.pem", "inner-ca.pem")] {
        let bytes = fs::read(request.bundle_dir.join(source))
            .map_err(|_| ProvisionError::new(ErrorCode::EnrollFailed, source, request.lang))?;
        crate::durable_file::write(&request.config_dir.join(dest), &bytes, 0o644)
            .map_err(|_| ProvisionError::new(ErrorCode::EnrollFailed, dest, request.lang))?;
    }
    shred(&request.invitation);
    Ok(())
}

fn path_arg(path: &Path) -> &str {
    path.to_str().unwrap_or("")
}

fn run(bin: &Path, args: &[&str], lang: Lang) -> Result<(), ProvisionError> {
    let output = command_output(bin, args)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(ProvisionError::new(
            ErrorCode::EnrollFailed,
            args.first().copied().unwrap_or("client"),
            lang,
        ))
    }
}

fn command_output(bin: &Path, args: &[&str]) -> Result<std::process::Output, ProvisionError> {
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|_| ProvisionError::new(ErrorCode::EnrollFailed, "spawn", Lang::En))
}

fn shred(path: &Path) {
    if let Ok(metadata) = fs::metadata(path) {
        if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
            use std::io::Write;
            let zeros = vec![0u8; metadata.len().min(1024 * 1024) as usize];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}
