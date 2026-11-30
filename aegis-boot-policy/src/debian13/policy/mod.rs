//! Debian lifecycle uses the shared dispatcher locks and shared removal owner.
mod authority;
mod boot;
mod cli;
mod engine;
mod host;
mod owned;
mod owner;
mod recovery;
mod release;
mod store;

use super::error::{need, refuse as error, Result};
pub(crate) use host::{framework_hook, framework_quarantine};
pub(crate) use owned::{BUILD_HOOK, PATHS, PROGRAM};
pub(crate) use owner::{completed, identity as owner_identity};

fn io<T, E>(value: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    value.map_err(|_| error(code))
}

pub(crate) fn run(arguments: &[String]) -> Result<super::command::Output> {
    cli::run(arguments)
}
pub(crate) use boot::BootContinuation;

pub(crate) fn boot_check(host: &mut super::host::Host, nonce: &str) -> Result<BootContinuation> {
    boot::check(host, nonce)
}
pub(crate) fn publish_boot_identity(nonce: &str) -> Result<()> {
    boot::publish(nonce)
}

#[cfg(test)]
#[path = "../tests/policy_tests.rs"]
pub(crate) mod tests;
