use super::renewal_capability::{
    self, help_transport_refusal, LeafStart, LEAF_AFTER_INVITE, REGISTRY_TIMER_WARNING,
};
use super::*;

pub(super) fn validate_name(name: Option<&str>, lang: Lang) -> Result<(), ProvisionError> {
    if name.is_some_and(|n| !crate::lifecycle_devices::name_ok(n)) {
        return Err(ProvisionError::new(
            ErrorCode::RemoteFailed,
            "device name",
            lang,
        ));
    }
    Ok(())
}

pub(super) async fn enable_leaf_before_invite(
    session: &mut Session,
    request: &InstallRequest,
    secrets: &Secrets,
    outcome: Outcome,
) -> Result<(Outcome, LeafStart), ProvisionError> {
    let plan = probe_leaf(session, request, secrets).await?;
    match plan {
        LeafStart::Deferred => {
            let outcome = label_invitation(session, request, secrets, outcome, None, true).await?;
            Ok((outcome, plan))
        }
        LeafStart::Immediate => Ok((outcome, plan)),
    }
}

async fn probe_leaf(
    session: &mut Session,
    request: &InstallRequest,
    secrets: &Secrets,
) -> Result<LeafStart, ProvisionError> {
    let prepared = crate::lifecycle::prepare_renewal_help(
        &request.user,
        secrets.password.as_ref().map(|secret| secret.expose()),
        request.lang,
    )?;
    let output = session
        .exec(
            &prepared.command,
            &prepared.stdin,
            std::time::Duration::from_secs(20),
        )
        .await
        .map_err(|error| {
            ProvisionError::new(
                ErrorCode::CommitApplied,
                help_transport_refusal(&error.detail),
                request.lang,
            )
        })?;
    renewal_capability::classify_renewal_help(output.status, &output.stdout)
        .map_err(|_| renewal_capability::renewal_refused(request.lang))
}

pub(super) async fn label_invitation(
    session: &mut Session,
    request: &InstallRequest,
    secrets: &Secrets,
    outcome: Outcome,
    name: Option<&str>,
    defer_leaf: bool,
) -> Result<Outcome, ProvisionError> {
    crate::lifecycle::execute_authenticated(
        session,
        &request.user,
        &crate::OwnerAction::ConfigureCertificateRenewal {
            defer_start: defer_leaf,
        },
        secrets.password.as_ref().map(|s| s.expose()),
        request.lang,
    )
    .await
    .map_err(|_| renewal_capability::renewal_refused(request.lang))?;
    if let Some(name) = name {
        let action = crate::OwnerAction::NameDevice {
            device_id: outcome.device_id.clone(),
            name: name.into(),
        };
        crate::lifecycle::execute_authenticated(
            session,
            &request.user,
            &action,
            secrets.password.as_ref().map(|s| s.expose()),
            request.lang,
        )
        .await
        .map_err(|_| {
            ProvisionError::new(
                ErrorCode::CommitApplied,
                "server committed; device name not confirmed; explicitly reuse and retry",
                request.lang,
            )
        })?;
    }
    Ok(outcome)
}

pub(super) async fn start_leaf_after_invite(
    session: &mut Session,
    request: &InstallRequest,
    secrets: &Secrets,
    plan: LeafStart,
) -> Option<&'static str> {
    let started = start_certificate_renewal(session, request, secrets).await;
    match plan {
        LeafStart::Immediate => started.err().map(|_| LEAF_AFTER_INVITE),
        LeafStart::Deferred => None,
    }
}

pub(super) fn timer_warning_from(stderr: &[u8]) -> Option<&'static str> {
    renewal_capability::registry_timer_off(stderr).then_some(REGISTRY_TIMER_WARNING)
}

pub(super) async fn start_certificate_renewal(
    session: &mut Session,
    request: &InstallRequest,
    secrets: &Secrets,
) -> Result<(), ProvisionError> {
    crate::lifecycle::execute_authenticated(
        session,
        &request.user,
        &crate::OwnerAction::ConfigureCertificateRenewal { defer_start: false },
        secrets.password.as_ref().map(|s| s.expose()),
        request.lang,
    )
    .await
    .map(|_| ())
    .map_err(|_| renewal_capability::renewal_refused(request.lang))
}
