//! Decode the existing private source before platform rendering.
use super::*;

pub(super) fn validate_scope(cfg: &mut Settings) -> Result<(), WinctlError> {
    // Scope is explicit. Do not silently turn a Linux-wide/direct installation
    // into a Windows SOCKS setup or relax an inner-authenticated profile.
    if !matches!(cfg.mode, Mode::Relay)
        || (cfg.windows_tunnel.is_none() && cfg.ingress.primary != IngressPrimary::Socks5)
        || cfg.ingress.allow_fallback
    {
        return Err(invalid("Windows installer requires mode=relay, ingress.primary=socks5 and allow_fallback=false"));
    }
    if let Some(tunnel) = cfg.windows_tunnel.as_mut() {
        tunnel.driver = PathBuf::new();
        tunnel.validate().map_err(|e| invalid(&e))?;
        tunnel.relay_pins(&cfg.relay).map_err(|e| invalid(&e))?;
    }
    if !cfg.socks.listen.ip().is_loopback() || !cfg.socks.require_loopback {
        return Err(invalid(
            "Windows SOCKS installation requires loopback-only access",
        ));
    }
    cfg.socks.validate_tcp_policy().map_err(|e| invalid(&e))?;
    if cfg.windows_tunnel.is_none() {
        aegis_core::managed_socks::prepare(&mut cfg.socks)
            .map_err(|_| invalid("managed local SOCKS credential rejected"))?;
    }
    if !cfg.relay.auth_token.is_empty() {
        aegis_core::auth_token::validate(&cfg.relay.auth_token).map_err(invalid)?;
    }
    cfg.validate_inner_tls().map_err(|e| invalid(&e))?;
    if cfg.relay.server.is_empty() {
        return Err(invalid("relay server is required"));
    }
    Ok(())
}

pub(super) fn render_config_online(
    source: &Path,
    root: &Path,
    online: bool,
) -> Result<PreparedConfig, WinctlError> {
    let raw = aegis_core::secret_file::read_config(source, 4 * 1024 * 1024)?;
    let text = std::str::from_utf8(&raw).map_err(|_| invalid("config encoding invalid"))?;
    let mut cfg: Settings = toml::from_str(text).map_err(|_| invalid("config parse invalid"))?;
    render_settings_online(
        &mut cfg,
        source.parent().unwrap_or_else(|| Path::new(".")),
        root,
        online,
    )
}

/// Names the kit's tunnel adapter in rendered settings: `wintun.dll` when the
/// kit brings Wintun, empty (aegis-tun) otherwise. `validate_scope` cleared
/// whatever the source named, so only the kit decides.
pub(super) fn with_adapter(config: Vec<u8>, wintun: bool) -> Result<Vec<u8>, WinctlError> {
    if !wintun {
        return Ok(config);
    }
    let text = std::str::from_utf8(&config).map_err(|_| invalid("config encoding"))?;
    let mut cfg: Settings = toml::from_str(text).map_err(|_| invalid("rendered config"))?;
    let Some(tunnel) = cfg.windows_tunnel.as_mut() else {
        return Ok(config);
    };
    tunnel.driver = aegis_core::tunnel_policy::WINTUN_DRIVER.into();
    tunnel.validate().map_err(|e| invalid(&e))?;
    let rendered = toml::to_string_pretty(&cfg).map_err(|_| invalid("config rendering failed"))?;
    Ok(rendered.into_bytes())
}
