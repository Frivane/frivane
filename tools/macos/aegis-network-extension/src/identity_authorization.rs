//! B-06 audit, v30 (S21j): proof of administrator presence for the
//! identity verbs, checked by the sandboxed provider itself.
//!
//! The XPC peer requirement proves only that a signed host sent a request,
//! and the console/admin euid check proves only who runs it. Any process of
//! the console admin can exec the signed host, so neither shows that a
//! person approved replacing or removing the identity. `import`,
//! `forget-identity` and `renew` therefore also carry an
//! `AuthorizationExternalForm` under [`AUTHORIZATION_KEY`]:
//!
//! - The host creates a fresh `AuthorizationRef`, registers
//!   [`IDENTITY_RIGHT`] when it is absent (`config.add.` lets anyone add a
//!   missing right) and admits its rule (`host_right_admitted`: a
//!   non-shared, **password-only** administrator authentication with
//!   AEGIS's own prompt; Touch ID is not offered, so a finger still resting
//!   from an earlier prompt cannot approve this one). It admits the shape
//!   of Apple's [`PROOF_RIGHT`] read-only (`proof_rule_admitted`), asks for
//!   the identity right with interaction allowed and a prompt naming the
//!   change (`IdentityChange::prompt`), then copies [`PROOF_RIGHT`] on the
//!   same reference without interaction and sends nothing unless that
//!   succeeds (`IdentityApproval` exists only after both).
//! - The provider runs in the App Sandbox. authd checks the caller's
//!   sandbox for every right before its rule, so the provider can never
//!   obtain an AEGIS right (v26 to v29 asked for one and were always
//!   refused: `Sandbox denied authorizing right`). The profile lets
//!   network-extension holders obtain [`PROOF_RIGHT`]
//!   (`system.services.systemconfiguration.network`), a k-of-n 1 rule
//!   whose only branch a non-root, unentitled creator outside Setup
//!   Assistant can satisfy is `authenticate-admin-nonshared`: a non-shared
//!   administrator credential at most 30 s old held by this very
//!   reference. authd keeps credentials per user, not per right, so the
//!   one the identity prompt stored satisfies it. The provider admits the
//!   identity rule and the proof rule read-only (`AuthorizationRightGet`
//!   has no sandbox check), re-creates the reference from the form and
//!   copies [`PROOF_RIGHT`] without interaction (`PROVIDER_COPY_RIGHTS` is
//!   the only right it ever copies), then destroys the rights. Every form is
//!   spent by its first presentation (`AuthorizationGate`, which remembers
//!   digests, never forms), admitted or not. The provider never writes the
//!   authorization database.
//! - Hosts v26 to v29 send their form under the legacy key and are refused
//!   `identity_authorization_host_outdated`; earlier hosts send none and are
//!   refused `identity_authorization_missing` (`provider_xpc`). Signed,
//!   hardened host code cannot be made to send the current key.
//!
//! `--disable-filter` and `--remove-filter` weaken the S20b leak guard and
//! are refused without an administrator at the prompt as well, under their
//! own right [`FILTER_RIGHT`] (its prompt names the leak guard, not the
//! identity; v30 makes it password-only under a new name too). They change
//! NEFilterManager from the host itself, with no provider to re-check, so
//! the host refuses a rule that is not admissible instead of repairing it:
//! a weak rule someone added first can only refuse the change, never let it
//! through without a prompt.
//!
//! The rules' credential timeout is bounded (`RIGHT_TIMEOUT_SECS`) rather
//! than 0: authd judges a credential's age against the rule on every
//! evaluation, so a timeout of 0 would expire the host's fresh credential
//! before the provider's non-interactive check. Re-prompting comes from the
//! non-shared rule and a fresh reference per host run, not from the timeout.
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    ffi::{c_char, c_void, CStr, CString},
    sync::{Mutex, PoisonError},
};

/// v30: the authorization right every identity-changing verb requires
/// (password-only; it replaces `LEGACY_IDENTITY_RIGHT`, whose rule an
/// earlier host registered with Touch ID allowed and which only an
/// administrator could change).
pub const IDENTITY_RIGHT: &CStr = c"dev.aegis.macos.identity-change";
/// The v26 to v29 identity right, left in place. No v30 host asks for it;
/// a kept v26 to v29 host still does, and the provider refuses what it then
/// sends (`identity_authorization_host_outdated`).
pub const LEGACY_IDENTITY_RIGHT: &CStr = c"dev.aegis.macos.identity-import";
/// v30: the right `--disable-filter` and `--remove-filter` require
/// (password-only, like `IDENTITY_RIGHT`).
pub const FILTER_RIGHT: &CStr = c"dev.aegis.macos.leak-guard-change";
/// The v26 to v29 leak-guard right, left in place. No v30 host asks for it,
/// but a kept v26 to v29 host still does, with Touch ID offered, and its
/// filter verbs need no provider: the packaging scripts remove the host
/// executable of every kept v25 to v29 copy (`pipeline.py
/// disarm-weak-host`, `LEAK_GUARD_PASSWORD_MIN`).
pub const LEGACY_FILTER_RIGHT: &CStr = c"dev.aegis.macos.leak-guard-weaken";
/// B-06 macOS LAN gateway: the right `--gateway-enable` and
/// `--gateway-disable` require (password-only, like `FILTER_RIGHT`). The
/// root gateway helper, which is not sandboxed, copies it itself from the
/// host's external form without interaction.
pub const GATEWAY_RIGHT: &CStr = c"dev.aegis.macos.gateway-change";
/// Apple's right that the provider's sandbox profile lets it obtain and
/// whose rule only a fresh, non-shared administrator credential satisfies
/// for the host's reference.
pub const PROOF_RIGHT: &CStr = c"system.services.systemconfiguration.network";
/// Every right the provider passes to `AuthorizationCopyRights`.
pub(crate) const PROVIDER_COPY_RIGHTS: [&CStr; 1] = [PROOF_RIGHT];
/// `kAuthorizationExternalFormLength`.
pub const EXTERNAL_FORM_LENGTH: usize = 32;
/// v30: the XPC key that carries the external form of an identity verb. A
/// provider that must refuse the hosts sending it renames it and moves
/// this one to `LEGACY_AUTHORIZATION_KEYS`.
pub(crate) const AUTHORIZATION_KEY: &CStr = c"identity-approval";
/// Keys earlier hosts sent their form under (v26 to v29).
pub(crate) const LEGACY_AUTHORIZATION_KEYS: [&CStr; 1] = [c"authorization"];
/// The registered rule's credential lifetime: long enough for the
/// provider's check after the host's prompt, never shared or cached across
/// host runs.
pub(crate) const RIGHT_TIMEOUT_SECS: i64 = 30;
/// Seconds the host waits for the administrator to answer the prompt.
pub const PROMPT_TIMEOUT_SECS: u64 = 120;
/// Spent-form digests the provider remembers. The destroyed rights already
/// refuse an older form; this bound only caps memory.
pub(crate) const MAX_SPENT_FORMS: usize = 1024;
/// Keys that delegate or bypass the user authentication of a rule.
const ESCALATING_KEYS: [&CStr; 6] = [
    c"rule",
    c"k-of-n",
    c"mechanisms",
    c"entitled",
    c"entitled-group",
    c"vpn-entitled-group",
];
/// Keys that grant a rule on an entitlement of the creator.
const ENTITLEMENT_KEYS: [&CStr; 3] = [c"entitled", c"entitled-group", c"vpn-entitled-group"];
/// The delegates `PROOF_RIGHT` may name (macOS 26.5: all four, in this
/// order); `PROOF_ADMIN_DELEGATE` must be one of them.
pub(crate) const PROOF_DELEGATES: [&str; 4] = [
    "is-root",
    "entitled",
    "_mbsetupuser-nonshared",
    "authenticate-admin-nonshared",
];
pub(crate) const PROOF_ADMIN_DELEGATE: &str = "authenticate-admin-nonshared";
/// The one mechanism of `entitled`: it checks the creator for an
/// Apple-private entitlement no third-party code can hold.
pub(crate) const ENTITLED_MECHANISM: &str = "builtin:entitled,privileged";
/// Bound for any string read from a rule (class, group, prompt, delegate).
const MAX_RULE_STRING: usize = 256;
/// Bound for a delegate or mechanism list.
const MAX_RULE_LIST: isize = 16;

// ---------------------------------------------------------------------------
// Right definition: what host and provider require of a rule.

/// The fields of a right definition that decide who may obtain it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RightDefinition {
    pub(crate) class: Option<String>,
    pub(crate) group: Option<String>,
    pub(crate) shared: Option<bool>,
    pub(crate) timeout: Option<i64>,
    pub(crate) authenticate_user: Option<bool>,
    pub(crate) allow_root: Option<bool>,
    pub(crate) session_owner: Option<bool>,
    /// v30: `password-only` (no Touch ID or smart card in the dialog).
    pub(crate) password_only: Option<bool>,
    /// v30: the `""` entry of `default-prompt` (the description the right
    /// was registered with).
    pub(crate) default_prompt: Option<String>,
    /// A `default-prompt` entry other than `""` whose text is not
    /// byte-equal to the `""` entry. Equal language copies are not this.
    pub(crate) prompt_differs: bool,
    /// v30: `k-of-n`, `rule` (one name or a list) and `mechanisms`.
    pub(crate) k_of_n: Option<i64>,
    pub(crate) rules: Option<Vec<String>>,
    pub(crate) mechanisms: Option<Vec<String>>,
    /// v30: one of `ENTITLEMENT_KEYS` is present.
    pub(crate) entitlement_keys: bool,
    /// One of `ESCALATING_KEYS` is present.
    pub(crate) escalating: bool,
    /// A judged key is present with an unexpected type, or a judged string
    /// contains U+0000 (`cf_string` returns nothing, not a C-string prefix).
    pub(crate) malformed: bool,
}

/// The rule the host registers for `right` (`IDENTITY_RIGHT` or
/// `FILTER_RIGHT`).
pub(crate) fn registered_definition(right: &CStr) -> RightDefinition {
    RightDefinition {
        class: Some("user".into()),
        group: Some("admin".into()),
        shared: Some(false),
        timeout: Some(RIGHT_TIMEOUT_SECS),
        authenticate_user: Some(true),
        allow_root: Some(false),
        session_owner: Some(false),
        password_only: Some(true),
        default_prompt: Some(right_text(right).0.to_string_lossy().into_owned()),
        ..RightDefinition::default()
    }
}

/// An administrator must authenticate into this reference alone, and the
/// credential must expire within `RIGHT_TIMEOUT_SECS`. A rule that is
/// shared, allows root, accepts the session owner, delegates to another
/// rule or entitlement, or is not a `user` rule of `admin`, is refused.
pub(crate) fn right_admissible(definition: &RightDefinition) -> bool {
    definition.class.as_deref() == Some("user")
        && definition.group.as_deref() == Some("admin")
        && definition.shared == Some(false)
        && definition
            .timeout
            .is_some_and(|timeout| (0..=RIGHT_TIMEOUT_SECS).contains(&timeout))
        && definition.authenticate_user != Some(false)
        && definition.allow_root != Some(true)
        && definition.session_owner != Some(true)
        && !definition.escalating
        && !definition.malformed
}

/// v30: an AEGIS right's rule: admissible, password-only, and the `""`
/// prompt the host registers. Language copies are admitted when each is
/// byte-equal to that `""` text; a copy that differs is refused. A judged
/// string that contains U+0000 is unreadable and the rule is malformed.
pub(crate) fn aegis_right_admissible(right: &CStr, definition: &RightDefinition) -> bool {
    right_admissible(definition)
        && definition.password_only == Some(true)
        && definition.default_prompt.as_deref() == right_text(right).0.to_str().ok()
        && !definition.prompt_differs
}

/// The refusal codes of one AEGIS right.
struct Codes {
    unavailable: &'static str,
    unregistered: &'static str,
    inadmissible: &'static str,
    cancelled: &'static str,
    denied: &'static str,
}
const IDENTITY_CODES: Codes = Codes {
    unavailable: "identity_authorization_unavailable",
    unregistered: "identity_authorization_right_unregistered",
    inadmissible: "identity_authorization_right_inadmissible",
    cancelled: "identity_authorization_cancelled",
    denied: "identity_authorization_denied",
};
const FILTER_CODES: Codes = Codes {
    unavailable: "filter_authorization_unavailable",
    unregistered: "filter_authorization_right_unregistered",
    inadmissible: "filter_authorization_right_inadmissible",
    cancelled: "filter_authorization_cancelled",
    denied: "filter_authorization_denied",
};
const GATEWAY_CODES: Codes = Codes {
    unavailable: "gateway_authorization_unavailable",
    unregistered: "gateway_authorization_right_unregistered",
    inadmissible: "gateway_authorization_right_inadmissible",
    cancelled: "gateway_authorization_cancelled",
    denied: "gateway_authorization_denied",
};
fn codes(right: &CStr) -> &'static Codes {
    if right == FILTER_RIGHT {
        &FILTER_CODES
    } else if right == GATEWAY_RIGHT {
        &GATEWAY_CODES
    } else {
        &IDENTITY_CODES
    }
}

/// The admission of an AEGIS right's rule by the host (before it prompts)
/// and, for `IDENTITY_RIGHT`, by the provider (before it checks a form):
/// registered and `aegis_right_admissible`. Nothing repairs it; an
/// inadmissible rule refuses.
pub(crate) fn host_right_admitted(
    right: &CStr,
    definition: Option<&RightDefinition>,
) -> Result<(), &'static str> {
    let codes = codes(right);
    match definition {
        None => Err(codes.unregistered),
        Some(definition) if aegis_right_admissible(right, definition) => Ok(()),
        Some(_) => Err(codes.inadmissible),
    }
}

/// One delegate of `PROOF_RIGHT`, judged by its name. Each branch a host
/// reference could take must need what it needs on this Mac today.
fn proof_delegate_admitted(name: &str, definition: &RightDefinition) -> bool {
    let plain = !definition.escalating && !definition.malformed;
    let user = definition.class.as_deref() == Some("user");
    match name {
        // A non-shared administrator credential, at most 30 s old.
        PROOF_ADMIN_DELEGATE => right_admissible(definition),
        // The creator's uid 0 only (a root session credential aside).
        "is-root" => {
            user && plain
                && definition.allow_root == Some(true)
                && definition.authenticate_user == Some(false)
                && definition.group.is_none()
                && definition.session_owner != Some(true)
        }
        // The session's user in `_mbsetupuser` (Setup Assistant) only.
        "_mbsetupuser-nonshared" => {
            user && plain
                && definition.group.as_deref() == Some("_mbsetupuser")
                && definition.authenticate_user == Some(false)
                && definition.allow_root != Some(true)
                && definition.session_owner != Some(true)
        }
        // Apple's private entitlement of the creator only.
        "entitled" => {
            definition.class.as_deref() == Some("evaluate-mechanisms")
                && definition.mechanisms.as_deref() == Some(&[ENTITLED_MECHANISM.to_owned()][..])
                && definition.rules.is_none()
                && definition.k_of_n.is_none()
                && definition.group.is_none()
                && !definition.entitlement_keys
                && !definition.malformed
        }
        _ => false,
    }
}

/// v30: `PROOF_RIGHT` still has the shape this design rests on: class
/// `rule`, k-of-n 1, only known delegates and among them
/// `authenticate-admin-nonshared`, each delegate as `proof_delegate_admitted`
/// requires, and nothing that grants it otherwise. Read-only; anything else
/// (an administrator's edit, a macOS update) refuses with a distinct code.
pub(crate) fn proof_rule_admitted(
    read: impl Fn(&CStr) -> Result<Option<RightDefinition>, &'static str>,
) -> Result<(), &'static str> {
    const UNEXPECTED: &str = "identity_authorization_proof_rule_unexpected";
    let unavailable = |_| IDENTITY_CODES.unavailable;
    let proof = read(PROOF_RIGHT).map_err(unavailable)?.ok_or(UNEXPECTED)?;
    let delegates = proof.rules.as_deref().ok_or(UNEXPECTED)?;
    if proof.malformed
        || proof.class.as_deref() != Some("rule")
        || proof.k_of_n != Some(1)
        || proof.mechanisms.is_some()
        || proof.entitlement_keys
        || !delegates.iter().any(|name| name == PROOF_ADMIN_DELEGATE)
        || !delegates
            .iter()
            .all(|name| PROOF_DELEGATES.contains(&name.as_str()))
    {
        return Err(UNEXPECTED);
    }
    for name in delegates {
        let right = CString::new(name.as_str()).map_err(|_| UNEXPECTED)?;
        let definition = read(&right).map_err(unavailable)?.ok_or(UNEXPECTED)?;
        if !proof_delegate_admitted(name, &definition) {
            return Err(UNEXPECTED);
        }
    }
    Ok(())
}

/// The provider's reading of an `AuthorizationCopyRights` status for
/// `PROOF_RIGHT`: `interaction not allowed` means no live credential (never
/// granted, older than the rule allows, or destroyed); `denied` is a rule
/// or sandbox refusal; anything else an unusable reference.
pub(crate) fn proof_status(status: i32) -> Result<(), &'static str> {
    match status {
        0 => Ok(()),
        ERR_AUTHORIZATION_INTERACTION_NOT_ALLOWED => Err("identity_authorization_expired"),
        ERR_AUTHORIZATION_DENIED => Err("identity_authorization_denied"),
        _ => Err("identity_authorization_invalid"),
    }
}

// ---------------------------------------------------------------------------
// Provider gate: each form is presented once.

/// Evaluates one external form without interaction and destroys its
/// rights, whatever the outcome.
pub(crate) trait FormVerifier {
    fn verify(&self, form: &[u8; EXTERNAL_FORM_LENGTH]) -> Result<(), &'static str>;
}

/// The provider's spent forms, as SHA-256 digests (a form is a bearer
/// token; its bytes are never retained).
pub(crate) struct AuthorizationGate {
    spent: Mutex<VecDeque<[u8; 32]>>,
}
impl AuthorizationGate {
    pub(crate) const fn new() -> Self {
        Self {
            spent: Mutex::new(VecDeque::new()),
        }
    }

    /// Admit one identity request's authorization. A missing or malformed
    /// form is refused before the verifier runs; a form already presented
    /// is refused as a replay. A form is spent before it is verified, so
    /// one that was refused (expired, denied) cannot be presented again.
    pub(crate) fn admit(
        &self,
        form: Option<&[u8]>,
        verifier: &impl FormVerifier,
    ) -> Result<(), &'static str> {
        let bytes = form.ok_or("identity_authorization_missing")?;
        let form: &[u8; EXTERNAL_FORM_LENGTH] = bytes
            .try_into()
            .map_err(|_| "identity_authorization_malformed")?;
        if form.iter().all(|byte| *byte == 0) {
            return Err("identity_authorization_malformed");
        }
        let digest: [u8; 32] = Sha256::digest(form).into();
        {
            let mut spent = self.spent.lock().unwrap_or_else(PoisonError::into_inner);
            if spent.contains(&digest) {
                return Err("identity_authorization_replayed");
            }
            if spent.len() == MAX_SPENT_FORMS {
                spent.pop_front();
            }
            spent.push_back(digest);
        }
        verifier.verify(form)
    }

    #[cfg(test)]
    pub(crate) fn spent(&self) -> usize {
        self.spent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// The provider process's one gate.
pub(crate) static PROVIDER_AUTHORIZATIONS: AuthorizationGate = AuthorizationGate::new();

/// v30: the provider's verifier, over a rule reader and a form copier so
/// its order is tested: the identity rule and the proof rule (read-only),
/// then each of `PROVIDER_COPY_RIGHTS` for the form, without interaction.
pub(crate) struct ProofVerifier<R, C> {
    pub(crate) read: R,
    pub(crate) copy: C,
}
impl<R, C> FormVerifier for ProofVerifier<R, C>
where
    R: Fn(&CStr) -> Result<Option<RightDefinition>, &'static str>,
    C: Fn(&[u8; EXTERNAL_FORM_LENGTH], &CStr) -> Result<i32, &'static str>,
{
    fn verify(&self, form: &[u8; EXTERNAL_FORM_LENGTH]) -> Result<(), &'static str> {
        let read = |right: &CStr| (self.read)(right).map_err(|_| IDENTITY_CODES.unavailable);
        host_right_admitted(IDENTITY_RIGHT, read(IDENTITY_RIGHT)?.as_ref())?;
        proof_rule_admitted(read)?;
        for right in PROVIDER_COPY_RIGHTS {
            proof_status((self.copy)(form, right)?)?;
        }
        Ok(())
    }
}

/// The provider's native verifier.
pub(crate) fn native_verifier() -> impl FormVerifier {
    ProofVerifier {
        read: read_right,
        copy: copy_external,
    }
}

/// The identity gate's view of `IDENTITY_RIGHT`: `admitted`, `unregistered`
/// (the host registers it at its first prompt), `inadmissible` or
/// `unavailable`.
pub(crate) fn identity_rule_state(
    read: impl Fn(&CStr) -> Result<Option<RightDefinition>, &'static str>,
) -> &'static str {
    match read(IDENTITY_RIGHT) {
        Err(_) => "unavailable",
        Ok(None) => "unregistered",
        Ok(Some(definition)) if aegis_right_admissible(IDENTITY_RIGHT, &definition) => "admitted",
        Ok(Some(_)) => "inadmissible",
    }
}

/// The identity gate's view of `PROOF_RIGHT`: `admitted`, `unexpected` or
/// `unavailable`.
pub(crate) fn proof_rule_state(
    read: impl Fn(&CStr) -> Result<Option<RightDefinition>, &'static str>,
) -> &'static str {
    match proof_rule_admitted(read) {
        Ok(()) => "admitted",
        Err(code) if code == IDENTITY_CODES.unavailable => "unavailable",
        Err(_) => "unexpected",
    }
}

/// v30: whether this process's sandbox lets it obtain `PROOF_RIGHT`, from
/// its own root reference (`is-root` grants it without a credential or a
/// prompt). A diagnostic only, never a proof of anything a host sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofProbe {
    Allowed,
    /// `errAuthorizationDenied`: the sandbox (or the rule) refuses it.
    Denied,
    /// Any other status (not root, authd error).
    Failed(i32),
    /// No reference could be created.
    Unavailable,
}
impl ProofProbe {
    pub(crate) fn of_status(status: i32) -> Self {
        match status {
            0 => Self::Allowed,
            ERR_AUTHORIZATION_DENIED => Self::Denied,
            other => Self::Failed(other),
        }
    }
    pub(crate) fn token(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Failed(_) => "failed",
            Self::Unavailable => "unavailable",
        }
    }
    pub(crate) fn status(self) -> Option<i32> {
        match self {
            Self::Allowed => Some(0),
            Self::Denied => Some(ERR_AUTHORIZATION_DENIED),
            Self::Failed(status) => Some(status),
            Self::Unavailable => None,
        }
    }
    /// v30 review: only `Allowed` and `Denied` answer whether this sandbox
    /// allows the right; `Failed` (an authd error) and `Unavailable` (no
    /// reference) say nothing about it and may pass.
    pub(crate) fn is_answer(self) -> bool {
        matches!(self, Self::Allowed | Self::Denied)
    }
}

/// v30 review: the provider keeps the probe's first answer
/// (`ProofProbe::is_answer`) for the life of its process. A failed or
/// unavailable probe is not kept, so an authd error while the extension
/// starts (early at boot, a dark wake) cannot close the identity gate until
/// the provider restarts: the next caller probes again. The lock is held
/// while one probe runs, so concurrent callers never probe twice at once.
pub(crate) struct ProbeCache(Mutex<Option<ProofProbe>>);
impl ProbeCache {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }
    pub(crate) fn get_or_probe(&self, probe: impl FnOnce() -> ProofProbe) -> ProofProbe {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(answer) = *kept {
            return answer;
        }
        let result = probe();
        if result.is_answer() {
            *kept = Some(result);
        }
        result
    }
}

/// The provider's probe: the listener runs it once at start, and the
/// identity gate reads it (again after a failure, `ProbeCache`).
pub(crate) fn proof_probe() -> ProofProbe {
    static PROBE: ProbeCache = ProbeCache::new();
    PROBE.get_or_probe(|| match Authorization::create_kept() {
        Ok(authorization) => {
            ProofProbe::of_status(authorization.copy_right(PROOF_RIGHT, FLAG_EXTEND_RIGHTS, None))
        }
        Err(_) => ProofProbe::Unavailable,
    })
}

#[path = "identity_authorization/native.rs"]
mod native;
#[cfg(test)]
pub(crate) use native::native_test;
use native::*;
pub(crate) use native::{read_right, right_text};

#[path = "identity_authorization/host.rs"]
mod host;
pub use host::*;

/// Lib-test stand-ins for the provider's verifier and the host's forms.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Admits every well-formed form: only the gate can refuse a replay.
    pub(crate) struct AdmitEveryForm;
    impl FormVerifier for AdmitEveryForm {
        fn verify(&self, _: &[u8; EXTERNAL_FORM_LENGTH]) -> Result<(), &'static str> {
            Ok(())
        }
    }

    /// A form no earlier call returned (in this test process).
    pub(crate) fn fresh_form() -> [u8; EXTERNAL_FORM_LENGTH] {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut form = [0x3C; EXTERNAL_FORM_LENGTH];
        form[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        form
    }
}

#[cfg(test)]
#[path = "identity_authorization_tests.rs"]
mod tests;

#[path = "identity_authorization/report.rs"]
mod report;
pub(crate) use native::read_right_shaped;
use report::MAX_REPORT_KEYS;
pub use report::*;
