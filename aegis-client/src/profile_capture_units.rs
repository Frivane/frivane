use super::CaptureUnitsArgs;

/// F20: both rendered texts for the installer. The owner's `--exclude-v6`
/// pins come from the same literal-endpoint function the worker uses to
/// decide which pins a grant must carry.
pub(crate) fn capture_units(args: &CaptureUnitsArgs) -> Result<serde_json::Value, String> {
    let config = crate::config::load_config(&args.config)
        .map_err(|_| "Capture units require a valid, trusted client configuration".to_string())?;
    let excludes = aegis_capture_privsep::units::literal_ipv6_excludes(
        crate::relay_endpoint_strings(&config.relay),
    );
    #[cfg(target_os = "linux")]
    let excludes =
        crate::ingress::wide::tun_smoltcp_engine::fleet_routes::grant_excludes(&config.relay)
            .map_err(|_| "Не удалось проверить план флота для захвата".to_string())?
            .unwrap_or(excludes);
    let inputs = aegis_capture_privsep::units::UnitInputs {
        client_bin: &args.client_bin,
        worker_user: &args.worker_user,
        state_dir: &args.state_dir,
        events_dir: &args.events_dir,
        excludes: &excludes,
    };
    let owner =
        aegis_capture_privsep::units::render_owner_unit(&inputs).map_err(|e| e.to_string())?;
    let worker =
        aegis_capture_privsep::units::render_worker_dropin(&inputs).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "schema": "aegis_client_capture_units_v1",
        "excludes": excludes.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "owner_unit": owner,
        "worker_dropin": worker,
    }))
}
