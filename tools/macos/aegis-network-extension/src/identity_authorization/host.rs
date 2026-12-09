use super::*;

// ---------------------------------------------------------------------------
// Host side.

/// What an identity approval is for; its prompt names the change, so a
/// dialog an unexpected process raised says what it would do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityChange {
    Fleet,
    Forget,
    Renew,
    /// `--import DIR`: the source directory's own name, when it is short
    /// and plain enough to show.
    Import {
        source: Option<String>,
    },
    /// v45 `--enroll`: the import of a just-issued identity for `device`
    /// (a valid device id, shown in the prompt), worded in Russian when
    /// `russian` (the system language); `replacing` when the provider holds
    /// an identity the import replaces.
    Join {
        device: Option<String>,
        russian: bool,
        replacing: bool,
    },
}
impl IdentityChange {
    /// v45: the join of `device` (shown only when it is a valid device id).
    pub fn join_of(device: &str, russian: bool, replacing: bool) -> Self {
        let device = aegis_core::secure_channel::registry::validate_device_id(device)
            .ok()
            .map(|()| device.to_owned());
        Self::Join {
            device,
            russian,
            replacing,
        }
    }

    /// The import of `dir`, naming its last component when it is at most 64
    /// ASCII letters, digits, `.`, `_`, `-` or spaces (never a path).
    pub fn import_of(dir: &std::path::Path) -> Self {
        let source = dir
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b))
            })
            .map(str::to_owned);
        Self::Import { source }
    }

    /// `kAuthorizationEnvironmentPrompt` for this change.
    pub(crate) fn prompt(&self) -> CString {
        if matches!(self, Self::Fleet) {
            return CString::new(crate::menu_l10n::fleet::text(
                crate::menu_l10n::fleet::Text::Approval,
            ))
            .unwrap_or_default();
        }
        let what = match self {
            Self::Fleet => unreachable!("fleet prompt returned above"),
            Self::Forget => {
                "remove this Mac's VPN device identity (forget-identity)".to_owned()
            }
            Self::Renew => "renew this Mac's VPN device certificate now (renew)".to_owned(),
            Self::Import { source: Some(name) } => format!(
                "replace this Mac's VPN device identity with the one in the folder \"{name}\" (import)"
            ),
            Self::Import { source: None } => {
                "replace this Mac's VPN device identity (import)".to_owned()
            }
            Self::Join {
                device,
                russian: true,
                replacing,
            } => {
                let named = device
                    .as_deref()
                    .map(|device| format!(" «{device}»"))
                    .unwrap_or_default();
                let what = if *replacing {
                    format!("заменит VPN-удостоверение этого Mac на удостоверение{named} из вашего приглашения (join)")
                } else {
                    format!("установит на этот Mac VPN-удостоверение{named} из вашего приглашения (join)")
                };
                return CString::new(format!(
                    "Frivane {what}. Вводите пароль администратора, только если вы сами начали это."
                ))
                .unwrap_or_default();
            }
            Self::Join {
                device, replacing, ..
            } => {
                let verb = if *replacing {
                    "replace this Mac's VPN device identity with"
                } else {
                    "install this Mac's VPN device identity"
                };
                match device {
                    Some(device) => format!("{verb} \"{device}\" from your invitation (join)"),
                    None if *replacing => format!("{verb} the one from your invitation (join)"),
                    None => format!("{verb} from your invitation (join)"),
                }
            }
        };
        CString::new(format!(
            "Frivane will {what}. Type an administrator password only if you started this."
        ))
        .unwrap_or_default()
    }
}

/// The host's view of Authorization Services, so the approval order is
/// tested without authd.
pub(crate) trait HostAuthority {
    type Reference;
    fn create(&self) -> Result<Self::Reference, &'static str>;
    fn read(&self, right: &CStr) -> Result<Option<RightDefinition>, &'static str>;
    fn register(&self, reference: &Self::Reference, right: &CStr) -> Result<(), &'static str>;
    /// `AuthorizationCopyRights` with extend rights, and interaction when
    /// `interactive`; the status.
    fn copy(
        &self,
        reference: &Self::Reference,
        right: &CStr,
        interactive: bool,
        prompt: Option<&CStr>,
    ) -> i32;
    fn external_form(
        &self,
        reference: &Self::Reference,
    ) -> Result<[u8; EXTERNAL_FORM_LENGTH], &'static str>;
}

/// One approval of `right` (`IDENTITY_RIGHT` or `FILTER_RIGHT`) in a fresh
/// reference: register the right when absent, admit its rule, (identity)
/// admit the proof rule, ask for the right with interaction (the only
/// interactive call), then (identity) copy `PROOF_RIGHT` without
/// interaction and make the form. Every refusal comes before anything is
/// sent; the reference is dropped (its rights destroyed) with it.
pub(crate) fn host_approve<A: HostAuthority>(
    authority: &A,
    right: &CStr,
    prompt: Option<&CStr>,
) -> Result<(A::Reference, Option<[u8; EXTERNAL_FORM_LENGTH]>), &'static str> {
    let codes = codes(right);
    let proved = right == IDENTITY_RIGHT;
    // B-06 macOS LAN gateway: the gateway right also travels as a form (to
    // the root helper), without the provider's proof right.
    let formed = proved || right == GATEWAY_RIGHT;
    let unavailable = |_| codes.unavailable;
    let reference = authority.create().map_err(unavailable)?;
    if authority.read(right).map_err(unavailable)?.is_none() {
        authority
            .register(&reference, right)
            .map_err(|_| codes.unregistered)?;
    }
    host_right_admitted(right, authority.read(right).map_err(unavailable)?.as_ref())?;
    if proved {
        proof_rule_admitted(|name| authority.read(name))?;
    }
    match authority.copy(&reference, right, true, prompt) {
        0 => {}
        ERR_AUTHORIZATION_CANCELED => return Err(codes.cancelled),
        _ => return Err(codes.denied),
    }
    if !formed {
        return Ok((reference, None));
    }
    if proved && authority.copy(&reference, PROOF_RIGHT, false, None) != 0 {
        return Err("identity_authorization_unprovable");
    }
    let form = authority.external_form(&reference).map_err(unavailable)?;
    Ok((reference, Some(form)))
}

/// The host's native authority.
struct NativeAuthority;
impl HostAuthority for NativeAuthority {
    type Reference = Authorization;
    fn create(&self) -> Result<Authorization, &'static str> {
        Authorization::create()
    }
    fn read(&self, right: &CStr) -> Result<Option<RightDefinition>, &'static str> {
        read_right(right)
    }
    fn register(&self, reference: &Authorization, right: &CStr) -> Result<(), &'static str> {
        write_right(reference, right)
    }
    fn copy(
        &self,
        reference: &Authorization,
        right: &CStr,
        interactive: bool,
        prompt: Option<&CStr>,
    ) -> i32 {
        let flags = if interactive {
            FLAG_INTERACTION_ALLOWED | FLAG_EXTEND_RIGHTS
        } else {
            FLAG_EXTEND_RIGHTS
        };
        reference.copy_right(right, flags, prompt)
    }
    fn external_form(
        &self,
        reference: &Authorization,
    ) -> Result<[u8; EXTERNAL_FORM_LENGTH], &'static str> {
        reference.external_form()
    }
}

/// An administrator's approval of one identity change, proved for
/// `PROOF_RIGHT`. Only `approve_identity_change` makes one (and a test
/// constructor); the host's identity requests take it by value, so none is
/// sent without the prompt. The reference stays alive until the provider
/// has answered (freeing it first would invalidate the form) and its
/// rights are destroyed when it is spent or dropped.
pub struct IdentityApproval {
    pub(super) authorization: Option<Authorization>,
    pub(super) form: [u8; EXTERNAL_FORM_LENGTH],
}
impl IdentityApproval {
    /// The form to send; valid while `self` lives.
    pub(crate) fn external_form(&self) -> &[u8] {
        &self.form
    }

    /// Destroy the rights now (also done on drop).
    pub(crate) fn spend(self) {
        drop(self.authorization);
    }

    #[cfg(test)]
    pub(crate) fn for_tests(form: [u8; EXTERNAL_FORM_LENGTH]) -> Self {
        Self {
            authorization: None,
            form,
        }
    }
}

/// v30: an administrator types a password to approve one identity change
/// (`host_approve` for `IDENTITY_RIGHT` with `change`'s prompt). Blocks
/// until the prompt is answered; the caller bounds the wait.
pub fn approve_identity_change(change: &IdentityChange) -> Result<IdentityApproval, &'static str> {
    let prompt = change.prompt();
    let (authorization, form) = host_approve(&NativeAuthority, IDENTITY_RIGHT, Some(&prompt))?;
    Ok(IdentityApproval {
        authorization: Some(authorization),
        form: form.ok_or(IDENTITY_CODES.unavailable)?,
    })
}

/// v26/v30: an administrator approves one `--disable-filter` or
/// `--remove-filter` at the password-only system prompt (`host_approve` for
/// `FILTER_RIGHT`), in a fresh reference whose rights are destroyed on
/// return. Blocks until the prompt is answered; the caller bounds the wait.
pub fn approve_filter_weakening() -> Result<(), &'static str> {
    host_approve(&NativeAuthority, FILTER_RIGHT, None).map(drop)
}

// ---------------------------------------------------------------------------
// B-06 macOS LAN gateway.

/// What a gateway approval is for; its prompt names the change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayChange {
    /// `--gateway-enable`: share AEGIS with the clients of `interface`
    /// (a sharing bridge name, shown only when it is one).
    Enable { interface: String, russian: bool },
    /// `--gateway-disable`.
    Disable { russian: bool },
}

impl GatewayChange {
    pub(crate) fn prompt(&self) -> CString {
        let text = match self {
            Self::Enable { interface, russian } => {
                let named =
                    crate::gateway_scope::sharing_bridge(interface).then_some(interface.as_str());
                match (named, russian) {
                    (Some(name), true) => format!("Frivane откроет VPN-туннель этого Mac для устройств локальной сети ({name}). Пока шлюз включён, Mac больше ничего не пересылает. Вводите пароль администратора, только если вы сами начали это."),
                    (None, true) => "Frivane откроет VPN-туннель этого Mac для устройств локальной сети. Пока шлюз включён, Mac больше ничего не пересылает. Вводите пароль администратора, только если вы сами начали это.".to_owned(),
                    (Some(name), false) => format!("Frivane will share this Mac's VPN tunnel with devices on its local network ({name}). While the gateway is on, the Mac forwards nothing else. Type an administrator password only if you started this."),
                    (None, false) => "Frivane will share this Mac's VPN tunnel with devices on its local network. While the gateway is on, the Mac forwards nothing else. Type an administrator password only if you started this.".to_owned(),
                }
            }
            Self::Disable { russian: true } => "Frivane перестанет открывать VPN-туннель для локальной сети и вернёт пересылку Mac в прежнее состояние. Вводите пароль администратора, только если вы сами начали это.".to_owned(),
            Self::Disable { russian: false } => "Frivane will stop sharing its VPN tunnel with the local network and restore the Mac's forwarding. Type an administrator password only if you started this.".to_owned(),
        };
        CString::new(text).unwrap_or_default()
    }
}

/// An administrator's approval of one gateway change: the external form
/// the root helper verifies itself. The reference stays alive until the
/// helper has answered; its rights are destroyed when spent or dropped.
pub struct GatewayApproval {
    pub(super) authorization: Option<Authorization>,
    pub(super) form: [u8; EXTERNAL_FORM_LENGTH],
}
impl GatewayApproval {
    pub fn external_form(&self) -> &[u8] {
        &self.form
    }
    pub fn spend(self) {
        drop(self.authorization);
    }
}

/// An administrator types a password to approve one gateway change
/// (`host_approve` for `GATEWAY_RIGHT`). Blocks until the prompt is
/// answered; the caller bounds the wait.
pub fn approve_gateway_change(change: &GatewayChange) -> Result<GatewayApproval, &'static str> {
    let prompt = change.prompt();
    let (authorization, form) = host_approve(&NativeAuthority, GATEWAY_RIGHT, Some(&prompt))?;
    Ok(GatewayApproval {
        authorization: Some(authorization),
        form: form.ok_or(GATEWAY_CODES.unavailable)?,
    })
}

/// The helper's verifier: the gateway rule read-only (AEGIS's
/// password-only administrator rule, nothing weaker), then the right
/// copied for the form without interaction.
pub(crate) struct GatewayVerifier<R, C> {
    pub(crate) read: R,
    pub(crate) copy: C,
}
impl<R, C> FormVerifier for GatewayVerifier<R, C>
where
    R: Fn(&CStr) -> Result<Option<RightDefinition>, &'static str>,
    C: Fn(&[u8; EXTERNAL_FORM_LENGTH], &CStr) -> Result<i32, &'static str>,
{
    fn verify(&self, form: &[u8; EXTERNAL_FORM_LENGTH]) -> Result<(), &'static str> {
        let definition = (self.read)(GATEWAY_RIGHT).map_err(|_| GATEWAY_CODES.unavailable)?;
        host_right_admitted(GATEWAY_RIGHT, definition.as_ref())?;
        match (self.copy)(form, GATEWAY_RIGHT)? {
            0 => Ok(()),
            _ => Err(GATEWAY_CODES.denied),
        }
    }
}

/// The helper process's spent gateway forms.
pub(crate) static HELPER_AUTHORIZATIONS: AuthorizationGate = AuthorizationGate::new();

/// Map the shared gate's form codes to the gateway's.
pub(crate) fn gateway_code(code: &'static str) -> &'static str {
    match code {
        "identity_authorization_missing" => "gateway_authorization_missing",
        "identity_authorization_malformed" => "gateway_authorization_malformed",
        "identity_authorization_replayed" => "gateway_authorization_replayed",
        other => other,
    }
}

/// Helper: admit one host's gateway form (spent on first presentation).
pub fn admit_gateway_form(form: Option<&[u8]>) -> Result<(), &'static str> {
    HELPER_AUTHORIZATIONS
        .admit(
            form,
            &GatewayVerifier {
                read: read_right,
                copy: copy_external_right,
            },
        )
        .map_err(gateway_code)
}

/// `copy_external` for any right (the helper copies `GATEWAY_RIGHT`).
fn copy_external_right(
    form: &[u8; EXTERNAL_FORM_LENGTH],
    right: &CStr,
) -> Result<i32, &'static str> {
    let authorization = Authorization::from_external(form)?;
    Ok(authorization.copy_right(right, FLAG_EXTEND_RIGHTS, None))
}
