//! Installed Windows memory lives under that version's protected state root.
use std::path::PathBuf;

pub(super) fn directory() -> Option<PathBuf> {
    let path = match std::env::var_os("AEGIS_CARRIER_MEMORY_DIR").filter(|p| !p.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => {
            let exe = std::env::current_exe().ok()?;
            let bin = exe.parent()?;
            if !bin.file_name()?.to_str()?.eq_ignore_ascii_case("bin") {
                return None;
            }
            let state = bin.parent()?.join("state");
            aegis_core::windows_file::trusted_directory(&state).ok()?;
            state.join("carrier-memory")
        }
    };
    if aegis_client::carrier_session::private_directory(&path) {
        Some(path)
    } else {
        tracing::warn!("carrier memory refused");
        None
    }
}
