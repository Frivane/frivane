//! Durable online enrollment transitions under the existing identity lock.
//! The device key is immutable; only a validated same-key successor can replace
//! the expected predecessor. No response grants a claim of fleet distribution.
use super::*;
use aegis_client::online_expectation::OnlineExpectation;
use aegis_client::online_renewal_schedule::{self as schedule, CertificateWarning};
use aegis_core::secure_channel::{
    ca_transition::{CaTransition, ProfileTransition},
    enrollment::{
        protocol::{self, ChallengeMessage, Operation, ProofPurpose, RequestBinding},
        renewal_due_unix,
    },
    enrollment_wire::EnrollmentReceipt,
};
use zeroize::{Zeroize, Zeroizing};

const REQUEST: &str = "online-request.json";
const RESPONSE: &str = "online-response.json";
const COMPLETED: &str = "online-completed.json";
const MIGRATION: &str = "online-profile-migration.json";
const CA_TRANSITION: &str = "online-ca-transition.json";
const PROFILE: &str = "bundle-profile.sha256";
const MAX_ONLINE: u64 = 256 * 1024;

#[cfg(all(target_os = "linux", feature = "qualification-attestation-hooks"))]
#[path = "device_identity_attestation.rs"]
mod attestation;

#[cfg(unix)]
#[path = "device_identity_refresh.rs"]
mod refresh;
#[cfg(unix)]
pub(crate) use refresh::{prepare_refresh, replace_refresh_invitation, RefreshSnapshot};

#[cfg(all(test, windows))]
mod windows_storage_tests {
    use super::*;

    #[test]
    fn online_state_preserves_acl_bounds_and_rejects_hard_links() {
        let parent = PathBuf::from(std::env::var_os("ProgramData").unwrap());
        let root = tempfile::Builder::new()
            .prefix("AEGIS-online-state-test-")
            .tempdir_in(parent)
            .unwrap();
        let store = Store::open(&root.path().join("identity"), true).unwrap();
        let first = serde_json::json!({"fixture": "first"});
        let next = serde_json::json!({"fixture": "replacement"});
        save_large(&store, REQUEST, &first, false).unwrap();
        assert!(save_large(&store, REQUEST, &next, false).is_err());
        assert_eq!(
            optional::<serde_json::Value>(&store, REQUEST).unwrap(),
            Some(first)
        );
        save_large(&store, REQUEST, &next, true).unwrap();
        assert_eq!(
            optional::<serde_json::Value>(&store, REQUEST).unwrap(),
            Some(next.clone())
        );
        let alias = store.path("hard-link.json");
        fs::hard_link(store.path(REQUEST), &alias).unwrap();
        assert!(read_large(&store, REQUEST).is_err());
        assert!(save_large(&store, REQUEST, &next, true).is_err());
        assert!(remove(&store, REQUEST).is_err());
        fs::remove_file(alias).unwrap();
        let oversized = "x".repeat(MAX_ONLINE as usize);
        assert!(save_large(&store, REQUEST, &oversized, true).is_err());
        assert_eq!(
            optional::<serde_json::Value>(&store, REQUEST).unwrap(),
            Some(next)
        );
        remove(&store, REQUEST).unwrap();
        assert!(optional::<serde_json::Value>(&store, REQUEST)
            .unwrap()
            .is_none());
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    version: u8,
    binding: RequestBinding,
    predecessor_certificate_pem: Option<String>,
    invitation: Option<String>,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(value) = &mut self.invitation {
            value.zeroize();
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedResponse {
    version: u8,
    receipt: EnrollmentReceipt,
    predecessor_certificate_pem: Option<String>,
    /// Present only for a renewal that replaces the pinned CA. Old journals omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_transition: Option<CaTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    predecessor_ca_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    successor_ca_pem: Option<String>,
    /// Same-CA profile-only successor, mutually exclusive with CA rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile_transition: Option<ProfileTransition>,
    /// Verified successor pair from the signed four-member public bundle.
    /// Old journals omit it and keep their protected predecessor ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    successor_browser_binding: Option<BrowserProfileBinding>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaIntent {
    version: u8,
    predecessor_ca_sha256: String,
    successor_ca_sha256: String,
    predecessor_profile_sha256: String,
    successor_profile_sha256: String,
    successor_certificate_sha256: String,
}
struct TransitionMaterial {
    statement: CaTransition,
    predecessor_ca_pem: String,
    successor_ca_pem: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    version: u8,
    old_sha256: String,
    new_sha256: String,
}

pub(crate) struct RequestMaterial {
    pub binding: RequestBinding,
    pub csr_pem: String,
    pub predecessor_certificate_pem: Option<String>,
    pub invitation: Option<Zeroizing<String>>,
    pub resume: bool,
}
#[derive(Serialize)]
pub(crate) struct LocalCompletion {
    pub device_id: String,
    pub certificate_sha256: String,
    pub not_after_unix_secs: u64,
    pub certificate_valid_now: bool,
    pub state: &'static str,
}
#[derive(Serialize)]
pub(crate) struct OnlineStatus {
    pub device_id: String,
    pub state: &'static str,
    pub not_before_unix_secs: Option<u64>,
    pub not_after_unix_secs: Option<u64>,
    pub renewal_due: bool,
    pub pending: bool,
    /// Validity left at the status instant (0 once expired).
    pub seconds_left: Option<u64>,
    /// `renewal_failed`, `renewal_overdue`, `expiring_soon` or `expired`.
    pub warning: Option<CertificateWarning>,
    /// Operator text for `warning`, with the time left.
    pub message: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct LocalRecovery {
    pub schema: &'static str,
    /// `runtime_recovery_required` permits only managed receipt recovery. It
    /// is never a readiness or current certificate authorization assertion.
    pub phase: &'static str,
    pub repaired: bool,
    pub pending_request: bool,
}

/// Commit exact signed browser custody while the identity is still prepared,
/// before the first request can leave this machine. A ready v1 identity cannot
/// be retroactively upgraded from a newly supplied bundle.
pub(crate) fn bind_initial_browser_identity(
    directory: &Path,
    profile_sha256: &str,
    browser_profile_id: Option<&str>,
) -> Result<()> {
    let store = Store::open(directory, false)?;
    let mut record = store.record()?;
    profile(&store, profile_sha256)?;
    match (record.version, browser_profile_id) {
        (1, None) => Ok(()),
        (2, Some(id)) => {
            let expected = aegis_client::device_bundle_profile::online::BrowserProfileBinding::new(
                profile_sha256,
                id,
            )?;
            ensure!(
                record.browser_profile_binding.as_ref() == Some(&expected),
                "protected browser identity differs from public bundle"
            );
            Ok(())
        }
        (1, Some(id)) => {
            ensure!(
                record.phase == "prepared"
                    && record.certificate_sha256.is_none()
                    && !store.path("device.pem").try_exists()?,
                "signed browser identity requires a prepared initial enrollment"
            );
            ensure!(
                optional::<Pending>(&store, REQUEST)?.is_none()
                    && optional::<SavedResponse>(&store, RESPONSE)?.is_none()
                    && optional::<SavedResponse>(&store, COMPLETED)?.is_none(),
                "signed browser identity cannot replace a pending or completed request"
            );
            record.version = 2;
            record.browser_profile_binding = Some(
                aegis_client::device_bundle_profile::online::BrowserProfileBinding::new(
                    profile_sha256,
                    id,
                )?,
            );
            store.save_record(&record, true)
        }
        _ => bail!("protected browser identity differs from public bundle"),
    }
}

/// Installer-local recovery of an existing pinned identity. Every expectation
/// is checked before changing a journal or certificate, under the same lock.
/// This path cannot create a key, request, pin or network connection.
pub(crate) fn recover_local(
    directory: &Path,
    bundle: &Path,
    expected_device_id: &str,
    now: u64,
) -> Result<LocalRecovery> {
    registry::validate_device_id(expected_device_id)?;
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    ensure!(
        record.device_id == expected_device_id,
        "device identity differs from recovery request"
    );
    let public = crate::device_bundle::online::OnlineProfile::load(bundle, &store.directory)?;
    profile(&store, public.digest())?;
    ensure!(
        sha(&public_input(&bundle.join("device-ca.pem"))?) == record.device_ca_sha256,
        "public profile CA differs from the existing device identity"
    );
    validate_prepared(&store, &record)?;
    ensure!(
        matches!(record.phase.as_str(), "prepared" | "ready"),
        "finish device preparation before local recovery"
    );
    let pending: Option<Pending> = optional(&store, REQUEST)?;
    if let Some(pending) = &pending {
        validate_pending(&store, &record, pending)?;
    }
    if let Some(response) = optional::<SavedResponse>(&store, RESPONSE)? {
        recovery_browser_binding(
            &record,
            public.digest(),
            public.browser_profile_id(),
            Some(&response),
        )?;
        // Unlike the explicit historical status repair, installer recovery
        // requires a currently valid successor before making any changes.
        validate_response(&store, &record, &response, now, false)?;
        let completion = finish_response(&store, &response, now)?;
        recovery_browser_binding(
            &store.record()?,
            public.digest(),
            public.browser_profile_id(),
            None,
        )?;
        ensure!(
            completion.certificate_valid_now,
            "recovered certificate is not currently valid"
        );
        return Ok(LocalRecovery {
            schema: "aegis_device_local_recovery_v1",
            phase: "ready",
            repaired: true,
            pending_request: false,
        });
    }
    recovery_browser_binding(&record, public.digest(), public.browser_profile_id(), None)?;
    let phase = if record.phase == "prepared" {
        "prepared"
    } else {
        let current = facts(&store, &record, &store.read("device.pem")?)?;
        ensure!(
            record.certificate_sha256.as_ref() == Some(&current.fingerprint),
            "installed certificate record changed; local response missing"
        );
        if now >= current.not_before_unix_secs && now < current.not_after_unix_secs {
            "ready"
        } else {
            // The authority may already have committed a response before
            // expiry. Only the managed runtime can recover it with fresh PoP;
            // the installer must not renew or redeem from its unbound shell.
            let recoverable = pending.as_ref().is_some_and(|pending| {
                pending.binding.operation == Operation::Renew
                    && pending.binding.predecessor_sha256.as_ref() == Some(&current.fingerprint)
            });
            ensure!(
                now >= current.not_after_unix_secs && recoverable,
                "device certificate is not currently valid and has no recoverable renewal request"
            );
            "runtime_recovery_required"
        }
    };
    Ok(LocalRecovery {
        schema: "aegis_device_local_recovery_v1",
        phase,
        repaired: false,
        pending_request: pending.is_some(),
    })
}

/// A retained RESPONSE may bridge only the cut between successor pin and v2
/// record publication. Its signed transition is validated by the caller before
/// finish_response mutates anything; absent a journal, require exact custody.
fn recovery_browser_binding(
    record: &Record,
    public_digest: &str,
    public_id: Option<&str>,
    response: Option<&SavedResponse>,
) -> Result<()> {
    match record.browser_profile_binding.as_ref() {
        None => ensure!(
            public_id.is_none(),
            "recovery browser identity differs from protected public bundle"
        ),
        Some(binding) => {
            if Some(binding.browser_profile_id()) != public_id {
                let saved = response.context("recovery browser response missing")?;
                let expected_id = public_id.context("recovery browser identity removed")?;
                let expected = BrowserProfileBinding::new(public_digest, expected_id)?;
                let transition = saved
                    .profile_transition
                    .as_ref()
                    .context("recovery browser transition missing")?;
                ensure!(
                    saved.successor_browser_binding.as_ref() == Some(&expected)
                        && transition.successor_browser_profile_id.as_deref() == Some(expected_id)
                        && transition.predecessor_profile_sha256 == binding.profile_sha256()
                        && transition.successor_profile_sha256 == public_digest,
                    "recovery browser identity differs from signed successor"
                );
            }
            let old_digest = response.and_then(|saved| {
                if saved
                    .profile_transition
                    .as_ref()
                    .is_some_and(|s| s.successor_profile_sha256 == public_digest)
                    || saved
                        .ca_transition
                        .as_ref()
                        .is_some_and(|s| s.successor_profile_sha256 == public_digest)
                {
                    Some(saved.receipt.binding.profile_sha256.as_str())
                } else {
                    None
                }
            });
            ensure!(
                binding.profile_sha256() == public_digest
                    || old_digest == Some(binding.profile_sha256()),
                "recovery browser identity differs from protected public bundle"
            );
        }
    }
    Ok(())
}

fn read_large(store: &Store, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let path = store.path(name);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    if store.machine {
        aegis_core::windows_file::validate_machine_private(&file)?;
    } else {
        aegis_core::windows_file::validate_private(&file, false)?;
    }
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_ONLINE,
        "online identity state exceeds bound"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1,
            "online identity state permissions or links invalid"
        );
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_ONLINE + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_ONLINE,
        "online identity state exceeds bound"
    );
    Ok(bytes)
}
fn optional<T: serde::de::DeserializeOwned>(store: &Store, name: &str) -> Result<Option<T>> {
    match read_large(store, name) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("online identity state invalid")?,
        )),
        Err(e) if is_missing(&e) => Ok(None),
        Err(e) => Err(e),
    }
}
fn save_large(store: &Store, name: &str, value: &impl Serialize, replace: bool) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    ensure!(
        bytes.len() as u64 <= MAX_ONLINE,
        "online identity state exceeds bound"
    );
    if replace {
        read_large(store, name)?;
    }
    store.save(name, &bytes, replace)
}
fn remove(store: &Store, name: &str) -> Result<()> {
    read_large(store, name)?;
    fs::remove_file(store.path(name))?;
    aegis_core::secret_file::sync_directory(&store.directory)?;
    Ok(())
}
fn profile(store: &Store, expected: &str) -> Result<()> {
    protocol::digest(expected)?;
    ensure!(
        std::str::from_utf8(&store.read(PROFILE)?)?.trim() == expected,
        "online profile does not match the durable identity pin"
    );
    ensure!(
        optional::<Migration>(store, MIGRATION)?.is_none(),
        "profile migration requires exact recovery"
    );
    Ok(())
}
fn facts(
    store: &Store,
    record: &Record,
    certificate: &[u8],
) -> Result<enrollment::ValidatedDeviceCertificate> {
    certificate_facts(store, record, certificate, &pinned_ca(store, record)?)
}
fn certificate_facts(
    store: &Store,
    record: &Record,
    certificate: &[u8],
    ca: &[u8],
) -> Result<enrollment::ValidatedDeviceCertificate> {
    let facts = enrollment::device_certificate_metadata(&record.device_id, certificate, ca)?;
    enrollment::validate_device_certificate(
        &record.device_id,
        certificate,
        ca,
        &store.read("device.key")?,
        facts.not_before_unix_secs,
    )?;
    Ok(facts)
}
fn pin_text(store: &Store) -> Result<String> {
    Ok(std::str::from_utf8(&store.read(PROFILE)?)?
        .trim()
        .to_owned())
}
fn transition_material(response: &SavedResponse) -> Result<Option<TransitionMaterial>> {
    ensure!(
        response.profile_transition.is_none()
            || (response.ca_transition.is_none()
                && response.predecessor_ca_pem.is_none()
                && response.successor_ca_pem.is_none()),
        "online response transition types conflict"
    );
    match (
        &response.ca_transition,
        &response.predecessor_ca_pem,
        &response.successor_ca_pem,
    ) {
        (None, None, None) => Ok(None),
        (Some(statement), Some(predecessor), Some(successor)) => {
            statement
                .verify_binding(predecessor.as_bytes(), successor.as_bytes())
                .map_err(|_| anyhow::anyhow!("CA transition rejected"))?;
            Ok(Some(TransitionMaterial {
                statement: statement.clone(),
                predecessor_ca_pem: predecessor.clone(),
                successor_ca_pem: successor.clone(),
            }))
        }
        _ => bail!("CA transition response is incomplete"),
    }
}
fn validate_pending(store: &Store, record: &Record, pending: &Pending) -> Result<()> {
    ensure!(pending.version == 1, "online request version invalid");
    pending.binding.validate()?;
    profile(store, &pending.binding.profile_sha256)?;
    validate_prepared(store, record)?;
    ensure!(
        sha(&store.read("device.csr")?) == pending.binding.csr_sha256,
        "pending CSR binding changed"
    );
    match pending.binding.operation {
        Operation::Redeem => {
            ensure!(
                pending.predecessor_certificate_pem.is_none(),
                "initial request has predecessor"
            );
            protocol::digest(
                pending
                    .invitation
                    .as_deref()
                    .context("pending invitation missing")?,
            )?;
            ensure!(
                record.phase == "prepared" || optional::<SavedResponse>(store, RESPONSE)?.is_some(),
                "initial request cannot replace an existing identity"
            );
        }
        Operation::Renew => {
            ensure!(
                pending.invitation.is_none(),
                "renewal cannot carry invitation"
            );
            let predecessor = pending
                .predecessor_certificate_pem
                .as_deref()
                .context("pending predecessor missing")?;
            let predecessor = facts(store, record, predecessor.as_bytes())?;
            ensure!(
                Some(&predecessor.fingerprint) == pending.binding.predecessor_sha256.as_ref(),
                "pending predecessor binding changed"
            );
            ensure!(record.phase == "ready", "renewal requires ready identity");
            if record.certificate_sha256.as_ref() != pending.binding.predecessor_sha256.as_ref() {
                let response: SavedResponse =
                    optional(store, RESPONSE)?.context("unrecorded certificate replacement")?;
                ensure!(
                    response.receipt.binding == pending.binding
                        && record.certificate_sha256.as_ref()
                            == Some(&response.receipt.certificate_sha256),
                    "unrecorded certificate replacement"
                );
            }
        }
    }
    Ok(())
}
/// The friend's `.aegis-invite` package, as written by
/// tools/macos/relay-ops/make-invite.py and read by the macOS app.
const INVITE_SCHEMA: &str = "aegis_device_invite_v1";

/// The single-use token from `--invitation-file`: either the bare token or
/// the friend's whole `.aegis-invite` package. A package is admitted only in
/// its exact canonical form, for this identity's device id and for the exact
/// four-file bundle the request is bound to (`package_for`); then its token is
/// used. Refusals name neither the file's bytes nor the token.
fn token_input(path: &Path, package_for: Option<(&str, &str)>) -> Result<Zeroizing<String>> {
    enrollment::trusted_parent(path)?;
    let input = read_private(path)?;
    let body = input.strip_suffix(b"\n").unwrap_or(&input);
    if body.first() == Some(&b'{') {
        let (device_id, profile_sha256) = package_for.context(
            "an invitation package is accepted only for the first redeem; use its bare token",
        )?;
        return invite_package_token(body, device_id, profile_sha256);
    }
    ensure!(input.len() <= 256, "invitation input exceeds bound");
    let token = Zeroizing::new(std::str::from_utf8(&input)?.trim().to_owned());
    protocol::digest(&token)?;
    Ok(token)
}

fn scrub_invite(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(scrub_invite),
        serde_json::Value::Object(map) => map.values_mut().for_each(scrub_invite),
        _ => {}
    }
}

fn invite_package_token(
    body: &[u8],
    device_id: &str,
    profile_sha256: &str,
) -> Result<Zeroizing<String>> {
    use aegis_client::public_profile_file::{profile_digest_bytes, MEMBERS};
    let mut value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| anyhow::anyhow!("invitation package is not canonical"))?;
    let admitted = (|| -> Result<Zeroizing<String>> {
        let object = value
            .as_object()
            .context("invitation package is not canonical")?;
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        ensure!(
            keys == ["bundle", "device_id", "invitation", "schema"],
            "invitation package is not canonical"
        );
        ensure!(
            object["schema"].as_str() == Some(INVITE_SCHEMA),
            "invitation package schema mismatch"
        );
        let package_device = object["device_id"]
            .as_str()
            .context("invitation package is not canonical")?;
        let token = Zeroizing::new(
            object["invitation"]
                .as_str()
                .context("invitation package token invalid")?
                .to_owned(),
        );
        let bundle = object["bundle"]
            .as_object()
            .context("invitation package is not canonical")?;
        let mut names: Vec<&str> = bundle.keys().map(String::as_str).collect();
        names.sort_unstable();
        let mut sorted = MEMBERS.to_vec();
        sorted.sort_unstable();
        ensure!(names == sorted, "invitation package is not canonical");
        let mut public: [Vec<u8>; 4] = Default::default();
        for (slot, name) in public.iter_mut().zip(MEMBERS) {
            *slot = bundle[name]
                .as_str()
                .context("invitation package is not canonical")?
                .as_bytes()
                .to_vec();
        }
        // Canonical form: keys sorted, no whitespace, strings as serde_json
        // writes them. The admitted values re-encode to the very bytes read.
        let mut encoded = Zeroizing::new(String::with_capacity(body.len()));
        encoded.push_str("{\"bundle\":{");
        for (n, name) in sorted.iter().enumerate() {
            if n > 0 {
                encoded.push(',');
            }
            encoded.push_str(&serde_json::to_string(name)?);
            encoded.push(':');
            encoded.push_str(&serde_json::to_string(
                bundle[*name]
                    .as_str()
                    .context("invitation package is not canonical")?,
            )?);
        }
        encoded.push_str("},\"device_id\":");
        encoded.push_str(&serde_json::to_string(package_device)?);
        encoded.push_str(",\"invitation\":");
        encoded.push_str(&Zeroizing::new(serde_json::to_string(token.as_str())?));
        encoded.push_str(",\"schema\":");
        encoded.push_str(&serde_json::to_string(INVITE_SCHEMA)?);
        encoded.push('}');
        ensure!(
            encoded.as_bytes() == body,
            "invitation package is not canonical"
        );
        ensure!(
            package_device == device_id,
            "invitation package is for another device"
        );
        ensure!(
            profile_digest_bytes(&public) == profile_sha256,
            "invitation package bundle differs from the inspected bundle"
        );
        protocol::digest(&token)
            .map_err(|_| anyhow::anyhow!("invitation package token invalid"))?;
        Ok(token)
    })();
    scrub_invite(&mut value);
    admitted
}

pub(super) fn ensure_idle(store: &Store) -> Result<()> {
    ensure!(
        optional::<Pending>(store, REQUEST)?.is_none()
            && optional::<SavedResponse>(store, RESPONSE)?.is_none()
            && optional::<Migration>(store, MIGRATION)?.is_none()
            && optional::<CaIntent>(store, CA_TRANSITION)?.is_none(),
        "finish the online identity transition before offline completion"
    );
    Ok(())
}

pub(crate) fn begin_online_request(
    directory: &Path,
    operation: Operation,
    profile_sha256: &str,
    invitation_file: Option<&Path>,
    now: u64,
) -> Result<RequestMaterial> {
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    profile(&store, profile_sha256)?;
    if let Some(binding) = record.browser_profile_binding.as_ref() {
        ensure!(
            binding.profile_sha256() == profile_sha256,
            "protected browser identity differs from request pin"
        );
    }
    ensure!(now > 0, "online request clock invalid");
    let existing: Option<Pending> = optional(&store, REQUEST)?;
    let resume = existing.is_some();
    let pending = if let Some(pending) = existing {
        validate_pending(&store, &record, &pending)?;
        ensure!(
            pending.binding.operation == operation,
            "a different online operation is pending"
        );
        if let Some(path) = invitation_file {
            let token = token_input(path, Some((&record.device_id, profile_sha256)))?;
            ensure!(
                pending.invitation.as_deref() == Some(token.as_str()),
                "supplied invitation differs from durable pending request"
            );
        }
        pending
    } else {
        ensure!(
            optional::<SavedResponse>(&store, RESPONSE)?.is_none(),
            "complete the retained local response before starting another request"
        );
        validate_prepared(&store, &record)?;
        let (predecessor_sha256, predecessor_certificate_pem, invitation) = match operation {
            Operation::Redeem => {
                ensure!(
                    record.phase == "prepared" && !store.path("device.pem").try_exists()?,
                    "initial issuance requires an uncompleted identity"
                );
                let token = token_input(
                    invitation_file
                        .context("a protected invitation file is required for the first request")?,
                    Some((&record.device_id, profile_sha256)),
                )?;
                (None, None, Some(token.to_string()))
            }
            Operation::Renew => {
                ensure!(
                    invitation_file.is_none() && record.phase == "ready",
                    "renewal requires ready identity without invitation"
                );
                let certificate = store.read("device.pem")?;
                let facts = facts(&store, &record, &certificate)?;
                ensure!(
                    record.certificate_sha256.as_ref() == Some(&facts.fingerprint),
                    "installed certificate record changed"
                );
                let due = renewal_due_unix(facts.not_before_unix_secs, facts.not_after_unix_secs);
                ensure!(
                    now >= due && now < facts.not_after_unix_secs,
                    "certificate renewal is not due or predecessor expired"
                );
                (
                    Some(facts.fingerprint),
                    Some(std::str::from_utf8(&certificate)?.to_owned()),
                    None,
                )
            }
        };
        let request_id = enrollment::new_invitation_token().to_string();
        let pending = Pending {
            version: 1,
            binding: RequestBinding {
                operation,
                request_id,
                profile_sha256: profile_sha256.to_owned(),
                csr_sha256: sha(&store.read("device.csr")?),
                predecessor_sha256,
            },
            predecessor_certificate_pem,
            invitation,
        };
        validate_pending(&store, &record, &pending)?;
        save_large(&store, REQUEST, &pending, false)?;
        pending
    };
    Ok(RequestMaterial {
        binding: pending.binding.clone(),
        csr_pem: std::str::from_utf8(&store.read("device.csr")?)?.to_owned(),
        predecessor_certificate_pem: pending.predecessor_certificate_pem.clone(),
        invitation: pending
            .invitation
            .as_ref()
            .map(|token| Zeroizing::new(token.clone())),
        resume,
    })
}

pub(crate) fn sign_online_request(
    directory: &Path,
    binding: &RequestBinding,
    challenge: &ChallengeMessage,
    purpose: ProofPurpose,
    now: u64,
) -> Result<Vec<u8>> {
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    let pending: Pending = optional(&store, REQUEST)?.context("online request not prepared")?;
    validate_pending(&store, &record, &pending)?;
    ensure!(
        pending.binding == *binding,
        "online request binding changed"
    );
    if purpose == ProofPurpose::Authorize && binding.operation == Operation::Renew {
        let predecessor = facts(
            &store,
            &record,
            pending
                .predecessor_certificate_pem
                .as_deref()
                .context("predecessor missing")?
                .as_bytes(),
        )?;
        ensure!(
            now >= predecessor.not_before_unix_secs && now < predecessor.not_after_unix_secs,
            "expired predecessor permits receipt recovery only"
        );
    }
    Ok(protocol::sign_proof(
        &store.read("device.key")?,
        challenge,
        binding,
        purpose,
        now,
    )?)
}

fn validate_response(
    store: &Store,
    record: &Record,
    response: &SavedResponse,
    now: u64,
    history: bool,
) -> Result<()> {
    ensure!(
        response.version == 1,
        "saved online response version invalid"
    );
    if let Some(binding) = response.successor_browser_binding.as_ref() {
        binding.validate()?;
        ensure!(
            response
                .profile_transition
                .as_ref()
                .is_some_and(|statement| {
                    binding.profile_sha256() == statement.successor_profile_sha256
                })
                && record.browser_profile_binding.is_some(),
            "saved successor browser binding rejected"
        );
    }
    if let Some(statement) = response.profile_transition.as_ref() {
        planned_browser_id_for_response(record, response, statement)?;
    }
    let material = transition_material(response)?;
    let receipt = &response.receipt;
    receipt.validate()?;
    if let Some(material) = &material {
        ensure!(
            optional::<Migration>(store, MIGRATION)?.is_none(),
            "profile migration requires exact recovery"
        );
        if !history {
            material
                .statement
                .verify(
                    material.predecessor_ca_pem.as_bytes(),
                    material.successor_ca_pem.as_bytes(),
                    now,
                )
                .map_err(|_| anyhow::anyhow!("CA transition rejected"))?;
        }
        let pin = pin_text(store)?;
        ensure!(
            receipt.binding.operation == Operation::Renew
                && receipt.binding.profile_sha256 == material.statement.predecessor_profile_sha256
                && (pin == material.statement.predecessor_profile_sha256
                    || pin == material.statement.successor_profile_sha256),
            "CA transition does not match the pinned renewal"
        );
        let ca = store.read("device-ca.pem")?;
        let predecessor = material.statement.predecessor_ca_sha256.as_str();
        let successor = material.statement.successor_ca_sha256.as_str();
        ensure!(
            (ca.as_slice() == material.predecessor_ca_pem.as_bytes()
                && record.device_ca_sha256 == predecessor)
                || (ca.as_slice() == material.successor_ca_pem.as_bytes()
                    && (record.device_ca_sha256 == predecessor
                        || record.device_ca_sha256 == successor)),
            "pinned device CA is outside the signed transition"
        );
        let key = store.read("device.key")?;
        let expected = enrollment::csr_for_key(
            &record.device_id,
            std::str::from_utf8(&key).context("device key encoding invalid")?,
        )?;
        ensure!(
            store.read("device.csr")?.as_slice() == expected.as_bytes(),
            "device CSR does not match the local key"
        );
    } else if let Some(statement) = response.profile_transition.as_ref() {
        ensure!(
            optional::<Migration>(store, MIGRATION)?.is_none(),
            "profile migration requires exact recovery"
        );
        let ca = pinned_ca(store, record)?;
        if history {
            statement.verify_binding(&ca)
        } else {
            statement.verify(&ca, now)
        }
        .map_err(|_| anyhow::anyhow!("profile transition rejected"))?;
        let pin = pin_text(store)?;
        ensure!(
            receipt.binding.operation == Operation::Renew
                && receipt.binding.profile_sha256 == statement.predecessor_profile_sha256
                && (pin == statement.predecessor_profile_sha256
                    || pin == statement.successor_profile_sha256),
            "profile transition does not match the pinned renewal"
        );
        validate_prepared(store, record)?;
    } else {
        profile(store, &receipt.binding.profile_sha256)?;
        validate_prepared(store, record)?;
    }
    ensure!(
        receipt.device_id == record.device_id
            && receipt.binding.csr_sha256 == sha(&store.read("device.csr")?),
        "response identity or CSR does not match local request"
    );
    let signed = if let Some(material) = &material {
        certificate_facts(
            store,
            record,
            receipt.certificate_pem.as_bytes(),
            material.successor_ca_pem.as_bytes(),
        )?
    } else {
        facts(store, record, receipt.certificate_pem.as_bytes())?
    };
    ensure!(
        signed.fingerprint == receipt.certificate_sha256
            && signed.not_before_unix_secs == receipt.not_before_unix_secs
            && signed.not_after_unix_secs == receipt.not_after_unix_secs,
        "response metadata does not match signed certificate"
    );
    if !history {
        ensure!(
            now >= signed.not_before_unix_secs && now < signed.not_after_unix_secs,
            "response certificate is not currently valid"
        );
    }
    match receipt.binding.operation {
        Operation::Redeem => ensure!(
            response.predecessor_certificate_pem.is_none(),
            "initial response has a predecessor"
        ),
        Operation::Renew => {
            let predecessor_pem = response
                .predecessor_certificate_pem
                .as_deref()
                .context("response predecessor missing")?;
            let predecessor = if let Some(material) = &material {
                certificate_facts(
                    store,
                    record,
                    predecessor_pem.as_bytes(),
                    material.predecessor_ca_pem.as_bytes(),
                )?
            } else {
                facts(store, record, predecessor_pem.as_bytes())?
            };
            let due = renewal_due_unix(
                predecessor.not_before_unix_secs,
                predecessor.not_after_unix_secs,
            );
            ensure!(
                receipt.binding.predecessor_sha256.as_ref() == Some(&predecessor.fingerprint)
                    && signed.not_before_unix_secs >= due
                    && signed.not_before_unix_secs < predecessor.not_after_unix_secs
                    && signed.not_after_unix_secs > predecessor.not_after_unix_secs,
                "renewal response does not extend the expected valid predecessor"
            );
        }
    }
    Ok(())
}
fn finish_response(store: &Store, response: &SavedResponse, now: u64) -> Result<LocalCompletion> {
    let mut record = store.record()?;
    validate_response(store, &record, response, now, true)?;
    let receipt = &response.receipt;
    let material = transition_material(response)?;
    if material.is_none() {
        ensure!(
            optional::<CaIntent>(store, CA_TRANSITION)?.is_none(),
            "CA transition journal conflicts with this response"
        );
    }
    // Check both journals before replacing either certificate or metadata.
    // Cleanup-time detection would otherwise leave a partially advanced local
    // identity beside a conflicting request after storage corruption.
    if let Some(pending) = optional::<Pending>(store, REQUEST)? {
        validate_pending(store, &record, &pending)?;
        ensure!(
            pending.binding == receipt.binding
                && pending.predecessor_certificate_pem == response.predecessor_certificate_pem,
            "saved response conflicts with the pending local request"
        );
    }
    match store.read("device.pem") {
        Ok(existing) => {
            let current = if let Some(material) = &material {
                let ca = if existing.as_slice() == receipt.certificate_pem.as_bytes() {
                    material.successor_ca_pem.as_bytes()
                } else {
                    material.predecessor_ca_pem.as_bytes()
                };
                certificate_facts(store, &record, &existing, ca)?
            } else {
                facts(store, &record, &existing)?
            };
            if current.fingerprint != receipt.certificate_sha256 {
                ensure!(
                    receipt.binding.operation == Operation::Renew
                        && receipt.binding.predecessor_sha256.as_ref()
                            == Some(&current.fingerprint)
                        && record.certificate_sha256.as_ref() == Some(&current.fingerprint),
                    "only the expected predecessor can be replaced"
                );
                store.save("device.pem", receipt.certificate_pem.as_bytes(), true)?;
            } else {
                ensure!(
                    existing.as_slice() == receipt.certificate_pem.as_bytes(),
                    "successor encoding differs from durable response"
                );
            }
        }
        Err(error) if is_missing(&error) => {
            ensure!(
                receipt.binding.operation == Operation::Redeem
                    && record.phase == "prepared"
                    && record.certificate_sha256.is_none(),
                "missing prior certificate cannot be replaced automatically"
            );
            store.save("device.pem", receipt.certificate_pem.as_bytes(), false)?;
        }
        Err(error) => return Err(error),
    }
    if record.certificate_sha256.as_ref() != Some(&receipt.certificate_sha256) {
        ensure!(
            (receipt.binding.operation == Operation::Redeem
                && record.phase == "prepared"
                && record.certificate_sha256.is_none())
                || (receipt.binding.operation == Operation::Renew
                    && record.phase == "ready"
                    && record.certificate_sha256.as_ref()
                        == receipt.binding.predecessor_sha256.as_ref()),
            "identity record is not the expected predecessor"
        );
        record.phase = "ready".into();
        record.certificate_sha256 = Some(receipt.certificate_sha256.clone());
        store.save_record(&record, true)?;
    }
    if let Some(material) = &material {
        apply_ca_transition(store, &mut record, response, material)?;
    }
    if let Some(statement) = response.profile_transition.as_ref() {
        apply_profile_transition(store, &mut record, response, statement)?;
    }
    let final_facts = facts(store, &record, &store.read("device.pem")?)?;
    ensure!(
        final_facts.fingerprint == receipt.certificate_sha256,
        "successor verification failed"
    );
    let completed: Option<SavedResponse> = optional(store, COMPLETED)?;
    save_large(store, COMPLETED, response, completed.is_some())?;
    // Request/token first; the retained full response still recovers the cut
    // after this unlink. Only then clear the response transaction journal.
    if let Some(pending) = optional::<Pending>(store, REQUEST)? {
        ensure!(
            pending.binding == receipt.binding,
            "request changed during completion"
        );
        remove(store, REQUEST)?;
    }
    if optional::<CaIntent>(store, CA_TRANSITION)?.is_some() {
        remove(store, CA_TRANSITION)?;
    }
    remove(store, RESPONSE)?;
    #[cfg(all(target_os = "linux", feature = "qualification-attestation-hooks"))]
    attestation::after_completion(store, response);
    Ok(completion(receipt, now))
}
fn apply_ca_transition(
    store: &Store,
    record: &mut Record,
    response: &SavedResponse,
    material: &TransitionMaterial,
) -> Result<()> {
    let predecessor = material.statement.predecessor_ca_sha256.as_str();
    let successor = material.statement.successor_ca_sha256.as_str();
    let ca = store.read("device-ca.pem")?;
    let ca_is_old = ca.as_slice() == material.predecessor_ca_pem.as_bytes();
    let ca_is_new = ca.as_slice() == material.successor_ca_pem.as_bytes();
    ensure!(
        ca_is_old || ca_is_new,
        "pinned device CA is outside the signed transition"
    );
    let pin = pin_text(store)?;
    let pin_is_old = pin == material.statement.predecessor_profile_sha256;
    let pin_is_new = pin == material.statement.successor_profile_sha256;
    ensure!(
        pin_is_old || pin_is_new,
        "profile pin is outside the signed transition"
    );
    check_browser_binding_transition(
        record,
        &material.statement.predecessor_profile_sha256,
        &material.statement.successor_profile_sha256,
    )?;
    if ca_is_old || pin_is_old || record.device_ca_sha256 != successor {
        let intent = CaIntent {
            version: 1,
            predecessor_ca_sha256: predecessor.to_owned(),
            successor_ca_sha256: successor.to_owned(),
            predecessor_profile_sha256: material.statement.predecessor_profile_sha256.clone(),
            successor_profile_sha256: material.statement.successor_profile_sha256.clone(),
            successor_certificate_sha256: response.receipt.certificate_sha256.clone(),
        };
        if let Some(existing) = optional::<CaIntent>(store, CA_TRANSITION)? {
            ensure!(
                existing == intent,
                "CA transition journal conflicts with the saved response"
            );
        } else {
            save_large(store, CA_TRANSITION, &intent, false)?;
        }
        if let Some(pending) = optional::<Pending>(store, REQUEST)? {
            ensure!(
                pending.binding == response.receipt.binding
                    && pending.predecessor_certificate_pem == response.predecessor_certificate_pem,
                "saved response conflicts with the pending local request"
            );
            remove(store, REQUEST)?;
        }
    }
    if ca_is_old {
        ensure!(
            record.device_ca_sha256 == predecessor,
            "pinned device CA record is outside the signed transition"
        );
        store.save("device-ca.pem", material.successor_ca_pem.as_bytes(), true)?;
        record.device_ca_sha256 = successor.to_owned();
        store.save_record(record, true)?;
    } else if record.device_ca_sha256 != successor {
        ensure!(
            record.device_ca_sha256 == predecessor,
            "pinned device CA record is outside the signed transition"
        );
        record.device_ca_sha256 = successor.to_owned();
        store.save_record(record, true)?;
    }
    if pin_is_old {
        store.save(
            PROFILE,
            material.statement.successor_profile_sha256.as_bytes(),
            true,
        )?;
    }
    advance_browser_binding(store, record, &material.statement.successor_profile_sha256)?;
    ensure!(
        pin_text(store)? == material.statement.successor_profile_sha256
            && sha(&store.read("device-ca.pem")?) == successor
            && record.device_ca_sha256 == successor,
        "CA transition did not persist"
    );
    reseal_residue_ca(store, material)?;
    Ok(())
}

/// RESPONSE is the durable replay journal: it is saved before the certificate
/// and pin can change, and removed only after both are committed. The pending
/// old-profile request must be removed before publishing the successor pin,
/// otherwise a cut would leave an old request beside the new identity.
fn apply_profile_transition(
    store: &Store,
    record: &mut Record,
    response: &SavedResponse,
    statement: &ProfileTransition,
) -> Result<()> {
    let ca = pinned_ca(store, record)?;
    statement
        .verify_binding(&ca)
        .map_err(|_| anyhow::anyhow!("profile transition rejected"))?;
    let pin = pin_text(store)?;
    ensure!(
        pin == statement.predecessor_profile_sha256 || pin == statement.successor_profile_sha256,
        "profile pin is outside the signed transition"
    );
    let next_id = planned_browser_id_for_response(record, response, statement)?;
    let next_binding = next_id
        .as_deref()
        .map(|id| BrowserProfileBinding::new(&statement.successor_profile_sha256, id))
        .transpose()?;
    if let Some(pending) = optional::<Pending>(store, REQUEST)? {
        ensure!(
            pin == statement.predecessor_profile_sha256
                && pending.binding == response.receipt.binding
                && pending.predecessor_certificate_pem == response.predecessor_certificate_pem,
            "saved response conflicts with pending profile transition"
        );
        remove(store, REQUEST)?;
    }
    if pin == statement.predecessor_profile_sha256 {
        store.save(PROFILE, statement.successor_profile_sha256.as_bytes(), true)?;
    }
    if record.browser_profile_binding != next_binding {
        record.browser_profile_binding = next_binding;
        store.save_record(record, true)?;
    }
    ensure!(
        pin_text(store)? == statement.successor_profile_sha256,
        "profile transition did not persist"
    );
    Ok(())
}

pub(super) fn planned_browser_id(
    current_digest: Option<&str>,
    current_id: Option<&str>,
    predecessor: &str,
    successor: &str,
    declared_digest: Option<&str>,
    declared_id: Option<&str>,
    supported: impl Fn(&str) -> bool,
) -> Result<Option<String>> {
    ensure!(
        current_digest.is_some() == current_id.is_some()
            && declared_digest.is_some() == declared_id.is_some(),
        "browser transition binding incomplete"
    );
    let Some(current_id) = current_id else {
        ensure!(
            declared_id.is_none(),
            "browser transition cannot introduce an identity"
        );
        return Ok(None);
    };
    let current_digest = current_digest.expect("checked pair");
    ensure!(
        current_digest == predecessor || current_digest == successor,
        "protected browser identity is outside the signed transition"
    );
    let next_id = match declared_id {
        Some(declared_id) => {
            ensure!(
                declared_digest == Some(successor)
                    && (current_digest != successor || current_id == declared_id),
                "successor browser identity differs from retained transition"
            );
            declared_id
        }
        None => current_id,
    };
    ensure!(supported(next_id), "successor browser identity unsupported");
    Ok(Some(next_id.to_owned()))
}

fn planned_browser_id_for_response(
    record: &Record,
    response: &SavedResponse,
    statement: &ProfileTransition,
) -> Result<Option<String>> {
    let signed_id = statement.successor_browser_profile_id.as_deref();
    let declared = response.successor_browser_binding.as_ref();
    if let Some(id) = signed_id {
        ensure!(
            declared.is_none_or(|binding| {
                binding.profile_sha256() == statement.successor_profile_sha256
                    && binding.browser_profile_id() == id
            }),
            "saved successor browser binding differs from signed ID"
        );
    } else {
        ensure!(
            declared.is_none(),
            "legacy profile transition cannot change browser ID"
        );
    }
    planned_browser_id(
        record
            .browser_profile_binding
            .as_ref()
            .map(BrowserProfileBinding::profile_sha256),
        record
            .browser_profile_binding
            .as_ref()
            .map(BrowserProfileBinding::browser_profile_id),
        &statement.predecessor_profile_sha256,
        &statement.successor_profile_sha256,
        signed_id.map(|_| statement.successor_profile_sha256.as_str()),
        signed_id,
        |id| aegis_chrome_profile::BrowserProfileId::parse(id).is_some(),
    )
}

/// CA rotation remains a same-ID operation. Its existing record update is
/// intentionally separate from the profile-only cross-ID journal.
fn check_browser_binding_transition(
    record: &Record,
    predecessor: &str,
    successor: &str,
) -> Result<()> {
    if let Some(binding) = record.browser_profile_binding.as_ref() {
        ensure!(
            binding.profile_sha256() == predecessor || binding.profile_sha256() == successor,
            "protected browser identity is outside the signed transition"
        );
    }
    Ok(())
}

fn advance_browser_binding(store: &Store, record: &mut Record, successor: &str) -> Result<()> {
    if let Some(binding) = record.browser_profile_binding.as_ref() {
        if binding.profile_sha256() != successor {
            record.browser_profile_binding = Some(BrowserProfileBinding::new(
                successor,
                binding.browser_profile_id(),
            )?);
            store.save_record(record, true)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod browser_transition_tests {
    use super::planned_browser_id;

    #[test]
    fn synthetic_cross_id_pair_advances_and_replays_without_shipping_second_id() {
        let old = "chrome-157-test-old";
        let new = "chrome-999-test-only";
        let accepted = |id: &str| id == old || id == new;
        assert_eq!(
            planned_browser_id(
                Some("old"),
                Some(old),
                "old",
                "new",
                Some("new"),
                Some(new),
                accepted
            )
            .unwrap(),
            Some(new.to_owned())
        );
        assert_eq!(
            planned_browser_id(
                Some("new"),
                Some(new),
                "old",
                "new",
                Some("new"),
                Some(new),
                accepted
            )
            .unwrap(),
            Some(new.to_owned())
        );
        for (digest, id, declared_digest, declared_id) in [
            ("new", old, Some("new"), Some(new)),
            ("old", old, Some("foreign"), Some(new)),
            ("foreign", old, Some("new"), Some(new)),
            ("old", old, Some("new"), Some("chrome-foreign")),
        ] {
            assert!(planned_browser_id(
                Some(digest),
                Some(id),
                "old",
                "new",
                declared_digest,
                declared_id,
                accepted,
            )
            .is_err());
        }
        assert!(
            planned_browser_id(None, None, "old", "new", Some("new"), Some(new), accepted).is_err()
        );
        assert_eq!(
            planned_browser_id(Some("old"), Some(old), "old", "new", None, None, accepted).unwrap(),
            Some(old.to_owned())
        );
    }
}

/// Advance only the CA member of an existing package residue seal, under the
/// identity lock and after the signed transition and response were verified.
/// RESPONSE remains durable until both writes finish, so a cut between them is
/// fail-closed and replayable. Never bless a foreign CA or a changed device key.
fn reseal_residue_ca(store: &Store, material: &TransitionMaterial) -> Result<()> {
    let Some(mut seal) = optional::<serde_json::Value>(store, "enrolled-residue.json")? else {
        return Ok(());
    };
    let predecessor = material.statement.predecessor_ca_sha256.as_str();
    let successor = material.statement.successor_ca_sha256.as_str();
    let sealed_ca = seal["bundle_sha256"]["device-ca.pem"]
        .as_str()
        .context("residue CA seal is missing")?;
    let ca = store.read("residue-device-ca.pem")?;
    let ca_hash = sha(&ca);
    ensure!(
        seal["schema"] == "aegis_enrolled_package_residue_v1"
            && seal["device_key_sha256"].as_str() == Some(sha(&store.read("device.key")?).as_str())
            && (sealed_ca == predecessor || sealed_ca == successor)
            && (ca_hash == predecessor || ca_hash == successor),
        "residue is outside the signed CA transition"
    );
    if ca_hash != successor {
        store.save(
            "residue-device-ca.pem",
            material.successor_ca_pem.as_bytes(),
            true,
        )?;
    }
    seal["bundle_sha256"]["device-ca.pem"] = successor.into();
    save_large(store, "enrolled-residue.json", &seal, true)
}
fn completion(receipt: &EnrollmentReceipt, now: u64) -> LocalCompletion {
    LocalCompletion {
        device_id: receipt.device_id.clone(),
        certificate_sha256: receipt.certificate_sha256.clone(),
        not_after_unix_secs: receipt.not_after_unix_secs,
        certificate_valid_now: now >= receipt.not_before_unix_secs
            && now < receipt.not_after_unix_secs,
        state: "issued_pending_distribution",
    }
}

pub(crate) fn accept_online_response(
    directory: &Path,
    receipt: &EnrollmentReceipt,
    now: u64,
) -> Result<LocalCompletion> {
    accept_response(directory, receipt, None, None, None, now)
}

/// Replace the pinned CA and profile only when `transition` verifies against
/// the CA this identity already holds. The device key and device id stay.
pub(crate) fn accept_signed_ca_transition(
    directory: &Path,
    receipt: &EnrollmentReceipt,
    transition: &CaTransition,
    successor_ca_pem: &[u8],
    now: u64,
) -> Result<LocalCompletion> {
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    let pinned = pinned_ca(&store, &record)?;
    transition
        .verify(&pinned, successor_ca_pem, now)
        .map_err(|_| anyhow::anyhow!("CA transition rejected"))?;
    let pin = pin_text(&store)?;
    ensure!(
        pin == transition.predecessor_profile_sha256
            && receipt.binding.profile_sha256 == transition.predecessor_profile_sha256
            && receipt.binding.operation == Operation::Renew,
        "CA transition does not match the pinned renewal"
    );
    let material = TransitionMaterial {
        statement: transition.clone(),
        predecessor_ca_pem: String::from_utf8(pinned)
            .map_err(|_| anyhow::anyhow!("CA transition rejected"))?,
        successor_ca_pem: std::str::from_utf8(successor_ca_pem)
            .map_err(|_| anyhow::anyhow!("CA transition rejected"))?
            .to_owned(),
    };
    drop(store);
    accept_response(directory, receipt, Some(material), None, None, now)
}

/// The same CA signs a different transcript from CA rotation. The old pin is
/// required before beginning; the durable saved response owns crash replay.
/// Test-only entry: its only callers are the Unix-only tests of this module
/// (`device_identity_online_tests.rs`); production uses the `_for_bundle` form.
#[cfg(all(test, unix))]
pub(crate) fn accept_signed_profile_transition(
    directory: &Path,
    receipt: &EnrollmentReceipt,
    transition: &ProfileTransition,
    now: u64,
) -> Result<LocalCompletion> {
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    let pinned = pinned_ca(&store, &record)?;
    transition
        .verify(&pinned, now)
        .map_err(|_| anyhow::anyhow!("profile transition rejected"))?;
    ensure!(
        pin_text(&store)? == transition.predecessor_profile_sha256
            && receipt.binding.profile_sha256 == transition.predecessor_profile_sha256
            && receipt.binding.operation == Operation::Renew,
        "profile transition does not match the pinned renewal"
    );
    drop(store);
    accept_response(
        directory,
        receipt,
        None,
        Some(transition.clone()),
        None,
        now,
    )
}

/// The production rollover entry point re-reads the successor bundle after
/// the network receipt and before its durable RESPONSE journal is created.
/// The signed successor digest must bind the exact catalog identity held by
/// the journal; a caller-supplied ID alone never authorizes a transition.
pub(crate) fn accept_signed_profile_transition_for_bundle(
    directory: &Path,
    receipt: &EnrollmentReceipt,
    transition: &ProfileTransition,
    successor_bundle: &Path,
    expected_binding: Option<&BrowserProfileBinding>,
    now: u64,
) -> Result<LocalCompletion> {
    let (public, digest, member_pins) =
        aegis_client::device_bundle_profile::load_snapshot(successor_bundle)?;
    ensure!(
        digest == transition.successor_profile_sha256,
        "profile transition successor bundle changed"
    );
    let binding = public
        .browser_profile_id
        .as_deref()
        .map(|id| BrowserProfileBinding::new(&digest, id))
        .transpose()?;
    ensure!(
        binding.as_ref() == expected_binding,
        "profile transition successor browser binding changed"
    );
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    let predecessor = pinned_ca(&store, &record)?;
    ensure!(
        member_pins.get("device-ca.pem") == Some(&sha(&predecessor)),
        "profile transition cannot change device CA"
    );
    transition
        .verify(&predecessor, now)
        .map_err(|_| anyhow::anyhow!("profile transition rejected"))?;
    ensure!(
        pin_text(&store)? == transition.predecessor_profile_sha256
            && receipt.binding.profile_sha256 == transition.predecessor_profile_sha256
            && receipt.binding.operation == Operation::Renew,
        "profile transition does not match the pinned renewal"
    );
    ensure!(
        record.browser_profile_binding.is_some() == binding.is_some(),
        "profile transition cannot introduce or remove a browser identity"
    );
    let predecessor_id = record
        .browser_profile_binding
        .as_ref()
        .map(BrowserProfileBinding::browser_profile_id);
    let successor_id = binding
        .as_ref()
        .map(BrowserProfileBinding::browser_profile_id);
    if predecessor_id != successor_id {
        ensure!(
            transition.successor_browser_profile_id.as_deref() == successor_id,
            "cross-ID profile transition requires signed successor ID"
        );
    } else if let Some(signed_id) = transition.successor_browser_profile_id.as_deref() {
        ensure!(
            Some(signed_id) == successor_id,
            "signed successor ID differs from public bundle"
        );
    }
    let changed_binding = if record
        .browser_profile_binding
        .as_ref()
        .map(BrowserProfileBinding::browser_profile_id)
        == binding
            .as_ref()
            .map(BrowserProfileBinding::browser_profile_id)
    {
        None
    } else {
        binding
    };
    drop(store);
    accept_response(
        directory,
        receipt,
        None,
        Some(transition.clone()),
        changed_binding,
        now,
    )
}

fn transition_matches(
    saved: &SavedResponse,
    material: Option<&TransitionMaterial>,
    profile: Option<&ProfileTransition>,
    successor_browser_binding: Option<&BrowserProfileBinding>,
) -> bool {
    if saved.profile_transition.as_ref() != profile
        || saved.successor_browser_binding.as_ref() != successor_browser_binding
    {
        return false;
    }
    match (
        material,
        &saved.ca_transition,
        &saved.predecessor_ca_pem,
        &saved.successor_ca_pem,
    ) {
        (None, None, None, None) => true,
        (None, Some(_), _, _) => true,
        (Some(material), Some(statement), Some(predecessor), Some(successor)) => {
            statement == &material.statement
                && predecessor == &material.predecessor_ca_pem
                && successor == &material.successor_ca_pem
        }
        _ => false,
    }
}

fn accept_response(
    directory: &Path,
    receipt: &EnrollmentReceipt,
    material: Option<TransitionMaterial>,
    profile: Option<ProfileTransition>,
    successor_browser_binding: Option<BrowserProfileBinding>,
    now: u64,
) -> Result<LocalCompletion> {
    ensure!(
        material.is_none() || profile.is_none(),
        "online response transition types conflict"
    );
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    if let Some(saved) = optional::<SavedResponse>(&store, RESPONSE)? {
        ensure!(
            serde_json::to_vec(&saved.receipt)? == serde_json::to_vec(receipt)?
                && transition_matches(
                    &saved,
                    material.as_ref(),
                    profile.as_ref(),
                    successor_browser_binding.as_ref()
                ),
            "response differs from retained completion"
        );
        return finish_response(&store, &saved, now);
    }
    let pending: Pending = match optional(&store, REQUEST)? {
        Some(pending) => pending,
        None => {
            let saved: SavedResponse =
                optional(&store, COMPLETED)?.context("no pending online request")?;
            validate_response(&store, &record, &saved, now, true)?;
            ensure!(
                serde_json::to_vec(&saved.receipt)? == serde_json::to_vec(receipt)?
                    && saved.profile_transition.as_ref() == profile.as_ref()
                    && saved.successor_browser_binding.as_ref()
                        == successor_browser_binding.as_ref()
                    && record.certificate_sha256.as_ref() == Some(&receipt.certificate_sha256),
                "response is not the last completed identity"
            );
            ensure!(
                facts(&store, &record, &store.read("device.pem")?)?.fingerprint
                    == receipt.certificate_sha256,
                "installed certificate differs from completed response"
            );
            return Ok(completion(receipt, now));
        }
    };
    validate_pending(&store, &record, &pending)?;
    ensure!(
        pending.binding == receipt.binding,
        "response binding differs from pending request"
    );
    let response = SavedResponse {
        version: 1,
        receipt: receipt.clone(),
        predecessor_certificate_pem: pending.predecessor_certificate_pem.clone(),
        ca_transition: material.as_ref().map(|item| item.statement.clone()),
        predecessor_ca_pem: material
            .as_ref()
            .map(|item| item.predecessor_ca_pem.clone()),
        successor_ca_pem: material.as_ref().map(|item| item.successor_ca_pem.clone()),
        profile_transition: profile,
        successor_browser_binding,
    };
    validate_response(&store, &record, &response, now, false)?;
    save_large(&store, RESPONSE, &response, false)?;
    finish_response(&store, &response, now)
}

/// Repair only a previously verified local response, before any new network
/// request. A response that expired during downtime completes state but reports
/// certificate_valid_now=false; it cannot activate traffic or authorize renew.
pub(crate) fn resume_online_response(
    directory: &Path,
    now: u64,
) -> Result<Option<LocalCompletion>> {
    let store = Store::open(directory, false)?;
    let response: Option<SavedResponse> = optional(&store, RESPONSE)?;
    if let Some(response) = response.as_ref() {
        let browser_bound = store.record()?.browser_profile_binding.is_some();
        ensure!(
            response.successor_browser_binding.is_none()
                && !(browser_bound && response.profile_transition.is_some()),
            "browser profile recovery requires the signed successor bundle"
        );
    }
    response
        .map(|response| finish_response(&store, &response, now))
        .transpose()
}

/// Replay a cross-ID RESPONSE only after re-reading the signed successor
/// bundle. Status-only and wrong-command paths cannot mutate that journal.
pub(crate) fn resume_online_response_for_bundle(
    directory: &Path,
    bundle: &Path,
    now: u64,
) -> Result<Option<LocalCompletion>> {
    let store = Store::open(directory, false)?;
    let response: Option<SavedResponse> = optional(&store, RESPONSE)?;
    let Some(response) = response else {
        return Ok(None);
    };
    if let Some(statement) = response.profile_transition.as_ref() {
        let (public, digest, member_pins) =
            aegis_client::device_bundle_profile::load_snapshot(bundle)?;
        let record = store.record()?;
        let pinned = pinned_ca(&store, &record)?;
        let planned_id = planned_browser_id_for_response(&record, &response, statement)?;
        ensure!(
            digest == statement.successor_profile_sha256
                && public.browser_profile_id.as_deref() == planned_id.as_deref()
                && member_pins.get("device-ca.pem") == Some(&sha(&pinned)),
            "cross-ID recovery successor bundle rejected"
        );
    }
    finish_response(&store, &response, now).map(Some)
}

pub(crate) fn online_status(directory: &Path, now: u64) -> Result<OnlineStatus> {
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    validate_prepared(&store, &record)?;
    let pending: Option<Pending> = optional(&store, REQUEST)?;
    if let Some(pending) = &pending {
        validate_pending(&store, &record, pending)?;
    }
    let response: Option<SavedResponse> = optional(&store, RESPONSE)?;
    if let Some(response) = &response {
        validate_response(&store, &record, response, now, true)?;
    }
    let has_pending = pending.is_some() || response.is_some();
    if record.phase == "prepared" {
        return Ok(OnlineStatus {
            device_id: record.device_id,
            state: "prepared",
            not_before_unix_secs: None,
            not_after_unix_secs: None,
            renewal_due: false,
            pending: has_pending,
            seconds_left: None,
            warning: None,
            message: None,
        });
    }
    ensure!(record.phase == "ready", "device preparation incomplete");
    let facts = facts(&store, &record, &store.read("device.pem")?)?;
    ensure!(
        record.certificate_sha256.as_ref() == Some(&facts.fingerprint),
        "installed certificate record changed; resume saved response"
    );
    let valid = now >= facts.not_before_unix_secs && now < facts.not_after_unix_secs;
    let due = renewal_due_unix(facts.not_before_unix_secs, facts.not_after_unix_secs);
    let seconds_left = facts.not_after_unix_secs.saturating_sub(now);
    let warning = schedule::status_warning(
        now,
        facts.not_before_unix_secs,
        facts.not_after_unix_secs,
        has_pending,
    );
    let renewal_failed = has_pending && now >= due;
    Ok(OnlineStatus {
        device_id: record.device_id,
        state: if valid {
            "ready"
        } else if now >= facts.not_after_unix_secs {
            "expired"
        } else {
            "not_yet_valid"
        },
        not_before_unix_secs: Some(facts.not_before_unix_secs),
        not_after_unix_secs: Some(facts.not_after_unix_secs),
        renewal_due: valid && now >= due,
        pending: has_pending,
        seconds_left: Some(seconds_left),
        warning,
        message: warning.map(|warning| schedule::message(warning, seconds_left, renewal_failed)),
    })
}

pub(crate) fn online_expectation(
    directory: &Path,
    profile_sha256: &str,
    now: u64,
) -> Result<OnlineExpectation> {
    let store = Store::open(directory, false)?;
    expectation_from_store(&store, profile_sha256, now, false)
}

/// The installed issuance for a session that renews in place (Linux and
/// Windows clients, audit 32): admits one journaled Renew request for
/// exactly the installed certificate, fully validated here under the same
/// lock, so a failed or running renewal does not stop the still-valid
/// session. Any other request, a saved response, a profile migration or a
/// CA transition still refuses, as in `online_expectation`.
pub(crate) fn online_expectation_beside_renewal(
    directory: &Path,
    profile_sha256: &str,
    now: u64,
) -> Result<OnlineExpectation> {
    let store = Store::open(directory, false)?;
    let renewing = match optional::<Pending>(&store, REQUEST)? {
        None => false,
        Some(pending) => {
            let record = store.record()?;
            validate_pending(&store, &record, &pending)?;
            ensure!(
                pending.binding.operation == Operation::Renew
                    && record.certificate_sha256.is_some()
                    && pending.binding.predecessor_sha256 == record.certificate_sha256
                    && pending.binding.profile_sha256 == profile_sha256,
                "a pending online request other than this certificate's renewal blocks the session"
            );
            true
        }
    };
    expectation_from_store(&store, profile_sha256, now, renewing)
}

fn expectation_from_store(
    store: &Store,
    profile_sha256: &str,
    now: u64,
    beside_renewal: bool,
) -> Result<OnlineExpectation> {
    #[cfg(unix)]
    return {
        let held =
            aegis_client::protected_online_expectation::ProtectedOnlineExpectation::from_held(
                &store.protected,
                profile_sha256,
            )?;
        if beside_renewal {
            held.expectation_beside_renewal_at(now)
        } else {
            held.expectation_at(now)
        }
    };
    #[cfg(windows)]
    {
        profile(store, profile_sha256)?;
        if beside_renewal {
            ensure!(
                optional::<SavedResponse>(store, RESPONSE)?.is_none()
                    && optional::<Migration>(store, MIGRATION)?.is_none()
                    && optional::<CaIntent>(store, CA_TRANSITION)?.is_none(),
                "finish the online identity transition before offline completion"
            );
        } else {
            ensure_idle(store)?;
        }
        let record = store.record()?;
        ensure!(
            record.phase == "ready",
            "policy acknowledgement requires a completed identity"
        );
        validate_prepared(store, &record)?;
        let current = facts(store, &record, &store.read("device.pem")?)?;
        ensure!(
            record.certificate_sha256.as_ref() == Some(&current.fingerprint)
                && now >= current.not_before_unix_secs
                && now < current.not_after_unix_secs,
            "policy acknowledgement requires the current valid certificate and local key"
        );
        let (issued_generation, snapshot_sha256) =
            if let Some(saved) = optional::<SavedResponse>(store, COMPLETED)? {
                validate_response(store, &record, &saved, now, false)?;
                ensure!(
                    saved.receipt.certificate_sha256 == current.fingerprint,
                    "issuance receipt belongs to a different certificate"
                );
                (
                    Some(saved.receipt.issued_generation),
                    Some(saved.receipt.snapshot_sha256),
                )
            } else {
                (None, None)
            };
        Ok(OnlineExpectation {
            certificate_sha256: current.fingerprint,
            not_after_unix_secs: current.not_after_unix_secs,
            issued_generation,
            snapshot_sha256,
        })
    }
}

/// Public facts only. Local enrollment readiness does not attest live relay
/// policy adoption, installed traffic, capture or release acceptance.
#[derive(serde::Serialize)]
pub(crate) struct BundleReadyStatus {
    pub schema: &'static str,
    pub device_id: String,
    pub profile_sha256: String,
    pub device_ca_sha256: String,
    pub certificate_sha256: String,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub checked_at_unix_secs: u64,
    pub local_only: bool,
}

pub(crate) fn bundle_ready(
    directory: &Path,
    device_id: &str,
    profile_sha256: &str,
    device_ca_sha256: &str,
    now: u64,
) -> Result<BundleReadyStatus> {
    // One existing lock covers every identity check. No saved-response repair,
    // invitation, profile pinning, key generation or network operation exists.
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    ensure!(
        record.device_id == device_id,
        "unexpected enrolled device identity"
    );
    ensure!(
        sha(&pinned_ca(&store, &record)?) == device_ca_sha256,
        "device issuer CA differs from public bundle"
    );
    let expected = expectation_from_store(&store, profile_sha256, now, false)?;
    let certificate = store.read("device.pem")?;
    let current = facts(&store, &record, &certificate)?;
    enrollment::validate_device_certificate(
        device_id,
        &certificate,
        &pinned_ca(&store, &record)?,
        &store.read("device.key")?,
        now,
    )?;
    ensure!(
        current.fingerprint == expected.certificate_sha256,
        "device certificate changed during readiness check"
    );
    let renewal_at = renewal_due_unix(current.not_before_unix_secs, current.not_after_unix_secs);
    ensure!(
        now < renewal_at,
        "device renewal is due before local admission"
    );
    Ok(BundleReadyStatus {
        schema: "aegis_device_bundle_ready_v1",
        device_id: record.device_id,
        profile_sha256: profile_sha256.to_owned(),
        device_ca_sha256: device_ca_sha256.to_owned(),
        certificate_sha256: expected.certificate_sha256,
        not_before_unix_secs: current.not_before_unix_secs,
        not_after_unix_secs: current.not_after_unix_secs,
        checked_at_unix_secs: now,
        local_only: true,
    })
}

pub(crate) fn enable_online(
    directory: &Path,
    migration: &crate::device_bundle::online::OnlineMigration,
) -> Result<()> {
    migrate_profile(directory, migration.old_digest(), migration.new_digest())
}
fn migrate_profile(directory: &Path, old: &str, new: &str) -> Result<()> {
    protocol::digest(old)?;
    protocol::digest(new)?;
    ensure!(old != new, "profile migration must change profile version");
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    ensure!(
        record.version == 1,
        "online migration cannot replace a signed browser identity"
    );
    validate_prepared(&store, &record)?;
    ensure!(
        optional::<Pending>(&store, REQUEST)?.is_none()
            && optional::<SavedResponse>(&store, RESPONSE)?.is_none()
            && optional::<CaIntent>(&store, CA_TRANSITION)?.is_none(),
        "finish pending enrollment before profile migration"
    );
    let pin = std::str::from_utf8(&store.read(PROFILE)?)?
        .trim()
        .to_owned();
    if let Some(pending) = optional::<Migration>(&store, MIGRATION)? {
        ensure!(
            pending.version == 1 && pending.old_sha256 == old && pending.new_sha256 == new,
            "different profile migration requires operator recovery"
        );
        ensure!(
            pin == old || pin == new,
            "profile changed outside pending migration"
        );
    } else {
        if pin == new {
            return Ok(());
        }
        ensure!(pin == old, "profile migration requires exact prior pin");
        save_large(
            &store,
            MIGRATION,
            &Migration {
                version: 1,
                old_sha256: old.into(),
                new_sha256: new.into(),
            },
            false,
        )?;
    }
    if pin == old {
        store.save(PROFILE, new.as_bytes(), true)?;
    }
    ensure!(
        std::str::from_utf8(&store.read(PROFILE)?)?.trim() == new,
        "profile migration did not persist"
    );
    remove(&store, MIGRATION)
}

#[cfg(test)]
mod renewal_due_tests {
    use super::renewal_due_unix;

    #[test]
    fn thirty_day_certificate_is_due_after_twenty_days() {
        let start = 1_700_000_000;
        let life = aegis_core::secure_channel::enrollment::DEFAULT_DEVICE_CERTIFICATE_LIFETIME_SECS;
        assert_eq!(life, 2_592_000);
        assert_eq!(renewal_due_unix(start, start + life), start + 1_728_000);
    }
}

#[cfg(all(test, unix))]
#[path = "device_identity_online_tests.rs"]
mod tests;
