//! Update is a binary repair, not an implicit pinned-profile migration.
use super::*;

pub(super) struct Context<'a> {
    pub request: &'a InstallRequest,
    pub secrets: &'a Secrets,
    pub session: &'a mut Session,
    pub mode: SudoMode,
    pub script: &'a str,
    pub installer_sha256: &'a str,
    pub registry_format: &'a str,
    pub facts: &'a Facts,
    pub advertise: Ipv4Addr,
    pub decision: &'a str,
}

pub(super) struct Checked {
    pub profile: Vec<u8>,
    pub bundle_digest: String,
}

fn refused(lang: Lang) -> ProvisionError {
    ProvisionError::new(
        ErrorCode::ExistingChoiceRequired,
        "update_profile_transition_required",
        lang,
    )
}

fn check(
    proposed: Vec<u8>,
    requested: Option<Carriers>,
    snapshot: &serde_json::Value,
    lang: Lang,
) -> Result<Checked, ProvisionError> {
    let encoded = snapshot["profile_b64"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 90_000)
        .ok_or_else(|| refused(lang))?;
    let installed = decode_b64(encoded.to_owned(), lang)?;
    if requested.is_some_and(|choice| choice != Carriers::of_profile(&installed)) {
        return Err(refused(lang));
    }
    let digest = snapshot["bundle_digest"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| refused(lang))?;
    let profile = crate::certificate_names::bind_profile(proposed, snapshot, "update", lang)
        .map_err(|_| refused(lang))?;
    Ok(Checked {
        profile,
        bundle_digest: digest.to_ascii_lowercase(),
    })
}

pub(super) async fn prepare(ctx: Context<'_>) -> Result<Option<Checked>, ProvisionError> {
    if ctx.decision != "update" {
        return Ok(None);
    }
    // A fresh read-only snapshot after any interrupted-run recovery. The
    // material owner rechecks this exact four-member digest under its lock.
    let snapshot = run_remote(
        ctx.session,
        ctx.mode,
        ctx.script,
        ctx.installer_sha256,
        &[
            "preflight".into(),
            "admit".into(),
            ctx.registry_format.into(),
        ],
        ctx.secrets,
        b"",
        Duration::from_secs(OWN_SERVER_ADMIT_SECONDS),
        ctx.request.lang,
        false,
    )
    .await?;
    let proposed = profile::profile_bytes(
        ctx.request.product_mode,
        ctx.advertise,
        ctx.request.relay_port,
        ctx.request.enroll_port,
        ctx.request.port,
        resolve_offer(ctx.request.carriers, ctx.decision, ctx.facts),
        ctx.request.lang,
    )?;
    check(proposed, ctx.request.carriers, &snapshot, ctx.request.lang).map(Some)
}

#[cfg(test)]
#[path = "update_precheck_tests.rs"]
mod tests;
