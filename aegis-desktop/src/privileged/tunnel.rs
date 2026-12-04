use super::process;
use crate::{
    model::{self, State, Status, Step},
    Result,
};

pub fn status(state: &State) -> Result<Status> {
    let output = process::run(
        "/usr/bin/systemctl",
        &[
            "show",
            "aegis-client.service",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
        ],
    )?;
    Ok(Status {
        step: state.step,
        service: model::service(&output),
        invitation_consumed: state.redeemed,
    })
}

pub fn installed(state: &State) -> Result<()> {
    if state.step != Step::Installed {
        return Err("complete setup before controlling the tunnel".into());
    }
    Ok(())
}
