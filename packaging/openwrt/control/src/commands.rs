//! Тот же исполнитель, что у шлюза; у apk отдельный срок.
use crate::Result;
use aegis_openwrt_gateway::process;
use std::process::Command;
use std::time::Duration;

pub const APK_BUDGET: Duration = Duration::from_secs(600);

pub fn prepare(command: &mut Command) {
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C");
}

pub fn execute(mut command: Command, budget: Duration, limit: usize) -> Result<String> {
    prepare(&mut command);
    Ok(process::run_limited(command, b"", budget, limit)?)
}

/// Команда apk: причину отказа пользователь видит от неё самой.
pub fn explained(mut command: Command, limit: usize) -> Result<String> {
    prepare(&mut command);
    Ok(process::run_explained(command, APK_BUDGET, limit)?)
}

#[cfg(test)]
#[path = "../tests/unit/deadlines.rs"]
mod tests;
