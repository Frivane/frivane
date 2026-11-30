//! Fixed production effects for the shared writer sequence.
use super::flow::{Effects, Issuance};
use super::*;
use anyhow::Context as _;

pub(super) struct Context {
    sidecar: Sidecar,
    scope: String,
    boot: String,
    raw: Vec<u8>,
    identity: custody::Snapshot,
    write_path: String,
}

pub(super) struct System;

#[async_trait::async_trait(?Send)]
impl Effects for System {
    type Context = Context;

    fn uid(&mut self) -> u32 {
        unsafe { libc::geteuid() }
    }

    async fn pid1(&mut self) -> Result<()> {
        super::pid1().await
    }

    fn upgrade_pending(&mut self) -> Result<bool> {
        match std::fs::symlink_metadata("/var/lib/aegis-install/client/gateway-upgrade-ready.json")
        {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn admit(&mut self) -> Result<Context> {
        prepare_context()
    }

    fn replay(&mut self, context: &Context) -> Result<()> {
        store::resume_online_response_for_bundle(
            &context.sidecar.identity_dir,
            &context.sidecar.bundle_dir,
            registry::unix_now()?,
        )?;
        Ok(())
    }

    fn issuance(&mut self, context: &Context) -> Result<Issuance> {
        let now = registry::unix_now()?;
        let sidecar = &context.sidecar;
        let issuance = store::online_expectation_beside_renewal(
            &sidecar.identity_dir,
            &sidecar.profile_sha256,
            now,
        )?;
        let status = store::online_status(&sidecar.identity_dir, now)?;
        Ok(Issuance {
            generation: issuance.issued_generation,
            snapshot: issuance.snapshot_sha256,
            device: status.device_id,
            expected_device: sidecar.device_id.clone(),
            certificate: issuance.certificate_sha256,
            not_before: status
                .not_before_unix_secs
                .context("certificate start absent")?,
            not_after: status
                .not_after_unix_secs
                .context("certificate expiry absent")?,
            now,
        })
    }

    fn attempt_due(&mut self, context: &Context, facts: &Issuance) -> Result<bool> {
        backoff::attempt_due(&retry_binding(context, facts)?, facts)
    }

    async fn renew(&mut self, context: &Context) -> Result<()> {
        let args = RenewArgs {
            identity_dir: context.sidecar.identity_dir.clone(),
            bundle_dir: context.sidecar.bundle_dir.clone(),
            if_due: true,
        };
        tokio::time::timeout(Duration::from_secs(120), device_enrollment::renew(&args))
            .await?
            .map_err(|_| {
                anyhow::anyhow!("gateway identity renewal refused; no data admission granted")
            })
    }

    fn failed(&mut self, context: &Context, facts: &Issuance) -> Result<()> {
        backoff::failed(&retry_binding(context, facts)?, registry::unix_now()?)
    }

    fn ready(&mut self, context: &Context) -> Result<()> {
        let sidecar = &context.sidecar;
        let args = crate::device_bundle::BundleReadyArgs {
            bundle_dir: sidecar.bundle_dir.clone(),
            identity_dir: sidecar.identity_dir.clone(),
            device_id: sidecar.device_id.clone(),
        };
        let ready = crate::device_bundle::ready_metadata(&args, registry::unix_now()?)?;
        ensure!(
            ready.schema == "aegis_device_bundle_ready_v1"
                && ready.local_only
                && ready.profile_sha256 == sidecar.profile_sha256
                && ready.device_id == sidecar.device_id,
            "gateway renewed identity is not locally ready"
        );
        Ok(())
    }

    fn recheck(&mut self, context: &Context) -> Result<()> {
        let sidecar = &context.sidecar;
        ensure!(
            custody::directory(&sidecar.identity_dir)?.same_directory(&context.identity)
                && custody::read(Path::new(SIGNED), 4096)? == context.raw
                && custody::read(Path::new(DROPIN), 65536)? == context.write_path.as_bytes()
                && scope(
                    &serde_json::from_slice(&custody::read(Path::new(STATE), 65536)?)?,
                    context.boot.trim()
                )? == context.scope,
            "gateway identity context changed during renewal"
        );
        Ok(())
    }

    fn succeeded(&mut self, context: &Context, facts: &Issuance) -> Result<()> {
        backoff::succeeded(&retry_binding(context, facts)?)
    }
}

fn retry_binding(context: &Context, facts: &Issuance) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&json!({
        "boot":context.boot,"profile":context.sidecar.profile_sha256,
        "identity":context.identity.key(),"device":context.sidecar.device_id,
        "certificate":facts.certificate,
    }))?)))
}

fn prepare_context() -> Result<Context> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let before: Value = serde_json::from_slice(&custody::read(Path::new(STATE), 65536)?)?;
    let bound_scope = scope(&before, boot.trim())?;
    let raw = custody::read(Path::new(SIGNED), 4096)?;
    let sidecar: Sidecar = serde_json::from_slice(&raw)?;
    ensure!(
        sidecar.schema == "aegis_b14_signed_gateway_v1",
        "gateway sidecar schema refused"
    );
    identity_path(&sidecar.identity_dir)?;
    let identity = custody::directory(&sidecar.identity_dir)?;
    let write_path = dropin(&sidecar.identity_dir)?;
    ensure!(
        custody::read(Path::new(DROPIN), 65536)? == write_path.as_bytes(),
        "gateway writer write path changed"
    );
    custody::read(&sidecar.bundle_dir.join("bundle.json"), 65536)?;
    let profile = load(&sidecar.bundle_dir)?;
    ensure!(
        profile.mode()? == WideProductMode::GatewayLan
            && profile_digest(&sidecar.bundle_dir)? == sidecar.profile_sha256
            && profile
                .gateway_capability
                .as_ref()
                .map(|cap| cap.scope_sha256.as_str())
                == Some(bound_scope.as_str()),
        "gateway writer signed scope changed"
    );
    Ok(Context {
        sidecar,
        scope: bound_scope,
        boot,
        raw,
        identity,
        write_path,
    })
}
