use super::{process, tunnel};
use crate::{model::State, Result};

pub fn collect(state: &State) -> Result<String> {
    // Explicit safe fields only. No identity, invitation, arbitrary journal
    // lines, network addresses, unit command lines or user filenames.
    let status = tunnel::status(state)?;
    let mut text = format!(
        "Frivane desktop diagnostics\nstep={:?}\nservice={:?}\n",
        status.step, status.service
    );
    for unit in [
        "aegis-client.service",
        "aegis-wide-tun-firewall.service",
        "aegis-foreign-policy-monitor.service",
    ] {
        text.push_str(&format!("\n{unit}\n"));
        text.push_str(&process::run(
            "/usr/bin/systemctl",
            &[
                "show",
                unit,
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "Result",
                "-p",
                "ExecMainStatus",
            ],
        )?);
    }
    text.push_str(&serde_json::to_string(&super::connection::diagnose())?);
    text.push('\n');
    Ok(text)
}
