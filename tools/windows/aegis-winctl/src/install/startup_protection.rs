//! Protection is committed before SCM can start a full tunnel, even if the
//! installed process cannot initialize. Only explicit disconnect releases it.
use super::{invalid, WinctlError};
use aegis_core::{
    windows_tunnel::{firewall, lifecycle},
    Settings,
};
use std::path::Path;

/// What a version switch hands to the version that starts next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Handover {
    /// An upgrade: the next version is this build and knows every layer.
    Full,
    /// A rollback, or the previous version restored after a failed switch:
    /// the next version may be older and know only the layers every build
    /// knows. Its own start adds the rest (review r3, N1).
    Common,
}

/// True when the profile asks for the block and it is now committed.
pub(super) fn arm(root: &Path, config: &Settings) -> Result<bool, WinctlError> {
    arm_for(root, config, Handover::Full)
}

fn arm_for(root: &Path, config: &Settings, handover: Handover) -> Result<bool, WinctlError> {
    let Some(tunnel) = &config.windows_tunnel else {
        return Ok(false);
    };
    if !tunnel.kill_switch {
        return Ok(false);
    }
    let pins = tunnel
        .relay_pins(&config.relay)
        .map_err(|error| invalid(&error))?;
    let _exclusive = lifecycle::Exclusive::acquire()?;
    let client = root.join("bin/aegis-client.exe");
    match handover {
        Handover::Full => firewall::protect_control(&client, &pins)?,
        Handover::Common => firewall::hand_over(&client, &pins)?,
    };
    Ok(true)
}

/// The committed block must be in the engine and belong to this installation
/// before anything may start the service.
pub(super) fn confirm(root: &Path) -> Result<(), WinctlError> {
    let status = firewall::inspect(Some(&root.join("bin/aegis-client.exe")))?;
    if status.persistent_blocks == 0 || !status.owned_by_installation {
        return Err(invalid(
            "network protection is not in place; the service was not started",
        ));
    }
    Ok(())
}

/// Hand an existing block from one installed version to another. A system
/// without this block stays as the operator left it.
pub(super) fn adopt(from: &Path, to: &Path, handover: Handover) -> Result<(), WinctlError> {
    let previous = from.join("bin/aegis-client.exe");
    if !firewall::inspect(Some(&previous))?.owned_by_installation {
        return Ok(());
    }
    let bytes =
        aegis_core::secret_file::read_config(&to.join("config/aegis.toml"), 4 * 1024 * 1024)?;
    let config: Settings =
        toml::from_str(std::str::from_utf8(&bytes).map_err(|_| invalid("config encoding"))?)
            .map_err(|_| invalid("config parse"))?;
    arm_for(to, &config, handover).map(drop)
}

/// The installation armed its block but could not register the service.
pub(super) fn release_unregistered(
    client: &Path,
    config: &Settings,
    error: WinctlError,
) -> WinctlError {
    if config.windows_tunnel.is_none() {
        return error;
    }
    let released = firewall::disconnect_owned(client);
    invalid(&format!(
        "service not registered: {error}; network protection removed: {released:?}"
    ))
}
