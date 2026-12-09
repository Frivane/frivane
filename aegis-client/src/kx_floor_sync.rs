//! Explicit device control fetch; no new request is sent by legacy operations.
use aegis_core::secure_channel::{
    kx_floor_delivery::Delivery, kx_floor_local::LocalConfig, registry,
};
use clap::Args;
use std::path::PathBuf;

#[derive(Clone, Debug, Args)]
pub(crate) struct FloorArgs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    custody: PathBuf,
}

// Keep the control-fetch future out of the main-thread startup frame.
#[inline(never)]
pub(crate) fn run(args: &FloorArgs) -> impl std::future::Future<Output = anyhow::Result<()>> + '_ {
    Box::pin(run_inner(args))
}

async fn run_inner(args: &FloorArgs) -> anyhow::Result<()> {
    let settings = crate::config::load_config(&args.config)?;
    let custody = LocalConfig::load(&args.custody)?;
    let tls = settings
        .relay
        .inner_tls
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("floor delivery requires device TLS"))?;
    // Pin exactly the CA already used by the device channel.
    let channel_ca = aegis_core::secure_channel::load_trust_roots(&tls.server_ca)?;
    let custody_ca = custody.ca()?;
    let pinned = aegis_core::secure_channel::trust_roots_from_pem(&custody_ca)?;
    anyhow::ensure!(
        channel_ca.roots == pinned.roots,
        "floor delivery CA mismatch"
    );
    if let Some(paths) = &tls.kx_floor {
        anyhow::ensure!(
            paths.document == custody.paths.document && paths.state == custody.paths.state,
            "floor custody paths mismatch"
        );
    }
    let bytes = crate::relay::fetch_floor(&settings.relay).await?;
    let delivery = Delivery::parse(&bytes)?;
    let successor = delivery.stage(
        &custody.paths,
        &custody.candidate_directory,
        &custody_ca,
        &custody.base_profile_sha256,
        &custody.current_profile_sha256,
        registry::unix_now()?,
    )?;
    println!(
        "{}",
        serde_json::json!({"event": "inner_kx_floor_staged", "acknowledgement": "candidate_only", "successor_profile_sha256": successor})
    );
    Ok(())
}
