//! F19: even missing-file/parent work belongs to the process-wide I/O owner.
use super::{admission_error, AegisError, StateBlockingAdmission, STATE_FILE_LIMIT};
use std::{io::Read, path::PathBuf};

pub(super) async fn read(
    admission: &StateBlockingAdmission,
    path: PathBuf,
) -> Result<Option<Vec<u8>>, AegisError> {
    admission
        .run(move || {
            // Preserve existing best-effort parent preparation and absent-file
            // semantics, but only after admission, on the owned blocking worker.
            let _ = crate::state_secret::ensure_private_parent_dir(&path);
            if !path.exists() {
                return Ok(None);
            }
            let file = std::fs::File::open(path).map_err(AegisError::Io)?;
            bounded_read(file).map(Some)
        })
        .await
        .map_err(|failure| admission_error(failure, "state_load_io_worker_failed"))?
}

pub(super) fn bounded_read(reader: impl Read) -> Result<Vec<u8>, AegisError> {
    let mut bytes = Vec::new();
    reader
        .take(STATE_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(AegisError::Io)?;
    if bytes.len() as u64 > STATE_FILE_LIMIT {
        return Err(AegisError::Config("state_snapshot_file_too_large".into()));
    }
    Ok(bytes)
}

pub(super) async fn quarantine(
    admission: &StateBlockingAdmission,
    path: PathBuf,
    destination: PathBuf,
) -> Result<(), AegisError> {
    admission
        .run(move || std::fs::rename(path, destination).map_err(AegisError::Io))
        .await
        .map_err(|failure| admission_error(failure, "state_quarantine_io_worker_failed"))?
}
