//! Private output publication; public bundle settings remain secret-free.
use super::*;

pub(super) fn render_with_capability(args: &BundleRenderArgs, sfu_capability: bool) -> Result<()> {
    validate_relay_geneva_arguments(args)?;
    if sfu_capability {
        ensure!(
            args.relay_geneva_request.is_none() && args.relay_geneva_profile_manifest.is_none(),
            "SFU media owner cannot mix a private Geneva request"
        );
    }
    let (profile, profile_sha256, member_pins) = if sfu_capability {
        #[cfg(feature = "sfu-media-vp8")]
        {
            load_snapshot_sfu_capability(&args.bundle_dir)?
        }
        #[cfg(not(feature = "sfu-media-vp8"))]
        anyhow::bail!("SFU media owner not compiled");
    } else {
        load_snapshot(&args.bundle_dir)?
    };
    let mut settings = selected_settings(args, &profile, sfu_capability)?;
    select_relay_geneva_request(args, &profile, &profile_sha256, &mut settings)?;
    validate_relay_geneva_manifest(args, &profile, &settings, &member_pins)?;
    if profile.browser_profile_id.is_some() {
        ensure!(
            cfg!(target_os = "linux"),
            "signed browser selection is admitted only by Linux client builds"
        );
        BrowserProfileSession::admit_relay(profile.browser_profile_id.as_deref(), &settings.relay)
            .map_err(anyhow::Error::msg)?;
    }
    ensure!(
        !directories_overlap(&args.identity_dir, &args.bundle_dir)?,
        "private device identity must be outside the public bundle"
    );
    if !args.validate_only
        && settings.ingress.primary == aegis_core::IngressPrimary::Socks5
        && !settings.ingress.wide.enabled
        && settings.windows_tunnel.is_none()
    {
        let path = settings
            .socks
            .auth_file
            .as_ref()
            .context("local SOCKS record missing")?;
        aegis_core::local_socks_auth::LocalSocksAuth::provision(path)?;
    }
    let _reservation =
        if args.validate_only || settings.ingress.primary != aegis_core::IngressPrimary::Socks5 {
            None
        } else {
            aegis_core::local_socks_endpoint::reserve(&settings.socks)?
        };
    if let Some(listener) = &_reservation {
        settings.socks.listen = listener.local_addr()?;
    }
    let rendered = zeroize::Zeroizing::new(toml::to_string_pretty(&settings)?);
    ensure!(
        profile_digest(&args.bundle_dir)? == profile_sha256,
        "public enrollment profile changed during rendering"
    );
    if args.validate_only {
        println!("managed device configuration validated; no profile pin or output written");
        return Ok(());
    }
    pin_profile_digest(&profile_sha256, &args.identity_dir)?;
    enrollment::write_private_new(&args.output, rendered.as_bytes())?;
    println!("managed inner TLS configuration rendered");
    Ok(())
}

fn selected_settings(
    args: &BundleRenderArgs,
    profile: &PublicProfile,
    sfu_capability: bool,
) -> Result<aegis_core::Settings> {
    Ok(match fs::symlink_metadata(&args.identity_dir) {
        Err(error) if args.validate_only && error.kind() == std::io::ErrorKind::NotFound => {
            // Pre-enrollment planning has no final identity or private sidecar.
            // Resolve and validate its existing ancestry without creating it.
            let identity =
                relay_geneva_planned_parent(&args.identity_dir.join(".aegis-planned-identity"))?;
            let config =
                relay_geneva_planned_parent(&args.config_dir.join(".aegis-planned-config"))?;
            ensure!(
                !directories_overlap(&identity, &config)?
                    && !directories_overlap(&identity, &args.bundle_dir.canonicalize()?)?,
                "private device identity must be outside configuration and public bundle"
            );
            if sfu_capability {
                #[cfg(feature = "sfu-media-vp8")]
                {
                    policy_settings_with_overlay_sfu_capability(
                        profile,
                        &args.identity_dir,
                        &args.config_dir,
                    )?
                }
                #[cfg(not(feature = "sfu-media-vp8"))]
                anyhow::bail!("SFU media owner not compiled");
            } else {
                policy_settings_with_overlay(profile, &args.identity_dir, &args.config_dir, false)?
            }
        }
        Err(_) => {
            return Err(anyhow::anyhow!(
                "private device identity directory rejected"
            ))
        }
        Ok(_) => {
            if sfu_capability {
                #[cfg(feature = "sfu-media-vp8")]
                {
                    policy_settings_with_overlay_sfu_capability(
                        profile,
                        &args.identity_dir,
                        &args.config_dir,
                    )?
                }
                #[cfg(not(feature = "sfu-media-vp8"))]
                anyhow::bail!("SFU media owner not compiled");
            } else {
                settings(profile, &args.identity_dir, &args.config_dir)?
            }
        }
    })
}
