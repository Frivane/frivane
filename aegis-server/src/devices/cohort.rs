//! Operator-only Chrome cohort choice before a single-use invitation is made.
//! The online issuer still checks the persisted exact bundle digest. This
//! selector cannot admit a browser ID absent from this build's catalog.

use crate::enrollment_store::IssuerConfig;
use aegis_core::secure_channel::enrollment::{self, protocol};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

const DOMAIN: &[u8] = b"AEGIS-CHROME-COHORT-V1\0";
const MAX_PLAN_BYTES: usize = 16 * 1024;
const MAX_ISSUER_BYTES: usize = 64 * 1024;
const MAX_BUNDLE_MEMBER_BYTES: usize = 64 * 1024;
const MEMBERS: [&str; 4] = [
    "bundle.json",
    "outer-ca.pem",
    "inner-ca.pem",
    "device-ca.pem",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u8,
    /// Operator-controlled, public seed. A changed seed can affect only new
    /// device IDs; retained invitations pin previous assignments.
    seed_sha256: String,
    cohorts: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    browser_profile_id: String,
    public_profile_sha256: String,
    public_bundle_dir: PathBuf,
    issuer_config: PathBuf,
    weight: u16,
}

#[derive(Deserialize)]
struct BundleIdentity {
    browser_profile_id: String,
}

/// The cohort plan, issuer facts and every digest member must all be read
/// from held regular files in trusted ancestry. `devices::read_public` is a
/// legacy credential reader and does not enforce this stronger identity.
fn read_cohort_file(path: &Path, max: usize) -> Result<Vec<u8>> {
    ensure!(path.is_absolute(), "cohort input path must be absolute");
    ensure!(
        !path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir)),
        "cohort input parent traversal refused"
    );
    #[cfg(unix)]
    for ancestor in path.ancestors() {
        ensure!(
            !fs::symlink_metadata(ancestor)?.file_type().is_symlink(),
            "cohort input symlink ancestry refused"
        );
    }
    #[cfg(windows)]
    aegis_core::windows_file::reject_reparse_ancestry(path)?;
    #[cfg(not(any(unix, windows)))]
    anyhow::bail!("cohort trusted file reads require Unix or Windows guards");
    enrollment::trusted_parent(path)?;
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
    let mut file = options.open(path)?;
    #[cfg(windows)]
    aegis_core::windows_file::validate_private(&file, true)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.len() <= max as u64,
        "cohort input must be a bounded regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid reads only this operator process identity.
        let uid = unsafe { libc::geteuid() };
        ensure!(
            (before.uid() == uid || before.uid() == 0)
                && before.mode() & 0o022 == 0
                && before.nlink() == 1,
            "cohort input owner, mode or link count rejected"
        );
    }
    let mut bytes = Vec::new();
    (&mut file).take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "cohort input grew beyond bound");
    let after = file.metadata()?;
    ensure!(
        after.is_file() && after.len() == before.len() && after.modified()? == before.modified()?,
        "cohort input changed while reading"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            after.dev() == before.dev()
                && after.ino() == before.ino()
                && after.ctime() == before.ctime()
                && after.ctime_nsec() == before.ctime_nsec()
                && after.nlink() == 1,
            "cohort input identity changed while reading"
        );
    }
    #[cfg(windows)]
    aegis_core::windows_file::validate_private(&file, true)?;
    Ok(bytes)
}

fn lower_digest(value: &str) -> Result<[u8; 32]> {
    protocol::digest(value)?;
    let decoded = hex::decode(value)?;
    Ok(decoded.try_into().expect("validated digest has 32 bytes"))
}

fn bundle_bytes(entry: &Entry) -> Result<[Vec<u8>; 4]> {
    ensure!(
        entry.public_bundle_dir.is_absolute(),
        "cohort bundle path must be absolute"
    );
    enrollment::trusted_parent(&entry.public_bundle_dir.join(MEMBERS[0]))?;
    ensure!(
        fs::symlink_metadata(&entry.public_bundle_dir)?
            .file_type()
            .is_dir(),
        "cohort bundle directory link refused"
    );
    let mut names = Vec::new();
    for item in fs::read_dir(&entry.public_bundle_dir)? {
        let item = item?;
        ensure!(
            item.file_type()?.is_file(),
            "cohort bundle links and directories refused"
        );
        names.push(item.file_name());
    }
    names.sort();
    let mut expected: Vec<_> = MEMBERS.iter().map(std::ffi::OsString::from).collect();
    expected.sort();
    ensure!(
        names == expected,
        "cohort bundle must have exactly four members"
    );
    let payload = MEMBERS.map(|member| -> Result<Vec<u8>> {
        let bytes = read_cohort_file(
            &entry.public_bundle_dir.join(member),
            MAX_BUNDLE_MEMBER_BYTES,
        )?;
        ensure!(
            !bytes
                .windows(b"PRIVATE KEY".len())
                .any(|part| part == b"PRIVATE KEY"),
            "private key in cohort public bundle"
        );
        Ok(bytes)
    });
    payload
        .into_iter()
        .collect::<Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("cohort bundle member count invalid"))
}

fn digest_bundle(payload: &[Vec<u8>; 4]) -> String {
    // Same four-member transcript as the installed client's public_profile_file.
    let mut digest = Sha256::new();
    for (name, bytes) in MEMBERS.iter().zip(payload) {
        digest.update(name.as_bytes());
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    hex::encode(digest.finalize())
}

fn validate_entry(entry: &Entry, registry_path: &Path) -> Result<()> {
    ensure!(
        aegis_chrome_profile::BrowserProfileId::parse(&entry.browser_profile_id).is_some(),
        "unqualified Chrome catalog identity"
    );
    lower_digest(&entry.public_profile_sha256)?;
    ensure!(
        (1..=10_000).contains(&entry.weight),
        "invalid cohort weight"
    );
    let payload = bundle_bytes(entry)?;
    let identity: BundleIdentity = serde_json::from_slice(&payload[0])
        .context("cohort bundle lacks an explicit browser identity")?;
    ensure!(
        identity.browser_profile_id == entry.browser_profile_id,
        "cohort catalog identity differs from bundle"
    );
    ensure!(
        digest_bundle(&payload) == entry.public_profile_sha256,
        "cohort digest differs from held bundle bytes"
    );
    for ca in &payload[1..] {
        enrollment::validate_public_certificate_chain(ca)?;
    }
    enrollment::validate_device_ca(&payload[3])?;
    ensure!(
        entry.issuer_config.is_absolute(),
        "cohort issuer path must be absolute"
    );
    let issuer: IssuerConfig =
        serde_json::from_slice(&read_cohort_file(&entry.issuer_config, MAX_ISSUER_BYTES)?)
            .context("cohort issuer configuration invalid")?;
    ensure!(
        registry_path.is_absolute() && issuer.registry == registry_path,
        "cohort issuer and invitation registry differ"
    );
    ensure!(
        issuer.ca_cert.is_absolute(),
        "cohort issuer CA path must be absolute"
    );
    ensure!(
        issuer.profile_sha256 == entry.public_profile_sha256,
        "cohort digest differs from issuer current profile"
    );
    ensure!(
        read_cohort_file(&issuer.ca_cert, MAX_BUNDLE_MEMBER_BYTES)? == payload[3],
        "cohort device CA differs from issuer current CA"
    );
    Ok(())
}

pub(super) fn select_profile_digest(
    plan_path: &Path,
    registry_path: &Path,
    device_id: &str,
) -> Result<String> {
    ensure!(plan_path.is_absolute(), "cohort plan path must be absolute");
    let bytes = read_cohort_file(plan_path, MAX_PLAN_BYTES)?;
    let mut plan: Plan = serde_json::from_slice(&bytes).context("cohort plan invalid")?;
    ensure!(plan.version == 1, "unsupported cohort plan version");
    let seed = lower_digest(&plan.seed_sha256)?;
    ensure!(
        (1..=8).contains(&plan.cohorts.len()),
        "cohort count invalid"
    );
    let mut ids = BTreeSet::new();
    let mut profiles = BTreeSet::new();
    let mut total_weight = 0u64;
    for entry in &plan.cohorts {
        ensure!(
            ids.insert(&entry.browser_profile_id),
            "duplicate cohort catalog identity"
        );
        ensure!(
            profiles.insert(&entry.public_profile_sha256),
            "duplicate cohort bundle digest"
        );
        validate_entry(entry, registry_path)?;
        total_weight += u64::from(entry.weight);
    }
    ensure!(total_weight <= 10_000, "cohort total weight exceeds bound");
    // Canonical ordering means an operator cannot change existing assignments
    // merely by reordering JSON. A changed seed/weight can affect only fresh IDs.
    plan.cohorts
        .sort_by(|a, b| a.browser_profile_id.cmp(&b.browser_profile_id));
    Ok(
        selected_entry(&plan.cohorts, &seed, device_id, total_weight)
            .public_profile_sha256
            .clone(),
    )
}

fn selected_entry<'a>(
    entries: &'a [Entry],
    seed: &[u8; 32],
    device_id: &str,
    total_weight: u64,
) -> &'a Entry {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(seed);
    hash.update((device_id.len() as u64).to_le_bytes());
    hash.update(device_id.as_bytes());
    let score = hash.finalize();
    let mut top = [0u8; 8];
    top.copy_from_slice(&score[..8]);
    let mut slot = u64::from_be_bytes(top) % total_weight;
    for entry in entries {
        if slot < u64::from(entry.weight) {
            return entry;
        }
        slot -= u64::from(entry.weight);
    }
    unreachable!("bounded nonempty cohort weights cover every slot")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_synthetic_cohorts_are_stable_under_manifest_reordering() {
        let entry = |id: &str, weight| Entry {
            browser_profile_id: id.to_owned(),
            public_profile_sha256: "ab".repeat(32),
            public_bundle_dir: PathBuf::from("/test-only"),
            issuer_config: PathBuf::from("/test-only"),
            weight,
        };
        // Synthetic IDs exercise only the pure selector. The production plan
        // validator still refuses either ID before this function is called.
        let mut entries = vec![entry("chrome-test-b", 7), entry("chrome-test-a", 3)];
        let seed = [0x5au8; 32];
        entries.sort_by(|a, b| a.browser_profile_id.cmp(&b.browser_profile_id));
        let first: Vec<_> = (0..100)
            .map(|n| {
                selected_entry(&entries, &seed, &format!("device-{n}"), 10)
                    .browser_profile_id
                    .clone()
            })
            .collect();
        assert!(first.iter().any(|id| id == "chrome-test-a"));
        assert!(first.iter().any(|id| id == "chrome-test-b"));
        entries.reverse();
        entries.sort_by(|a, b| a.browser_profile_id.cmp(&b.browser_profile_id));
        let second: Vec<_> = (0..100)
            .map(|n| {
                selected_entry(&entries, &seed, &format!("device-{n}"), 10)
                    .browser_profile_id
                    .clone()
            })
            .collect();
        assert_eq!(first, second);
    }
}
