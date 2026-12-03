use super::{process, tunnel};
use crate::{model::State, Result};

pub fn run(state: &State) -> Result<()> {
    tunnel::installed(state)?;
    process::run("/usr/bin/systemctl", &["start", "aegis-client.service"])?;
    Ok(())
}
