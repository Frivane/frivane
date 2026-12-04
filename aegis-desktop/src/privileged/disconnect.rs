use super::{process, tunnel};
use crate::{model::State, Result};

pub fn run(state: &State) -> Result<()> {
    tunnel::installed(state)?;
    // Stop deliberately retains the existing full-wide guard.
    process::run("/usr/bin/systemctl", &["stop", "aegis-client.service"])?;
    Ok(())
}
