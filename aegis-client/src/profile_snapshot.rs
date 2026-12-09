//! Public file snapshot, exact member set and digest.
use super::*;

pub(super) fn load_snapshot_with_capability(
    directory: &Path,
    sfu_capability: bool,
) -> Result<(PublicProfile, String, BTreeMap<String, String>)> {
    use sha2::{Digest, Sha256};
    enrollment::trusted_parent(&directory.join("bundle.json"))?;
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "public bundle directories and links are forbidden"
        );
        names.push(entry.file_name());
    }
    names.sort();
    let has_ca = names.iter().any(|name| name == CA_TRANSITION_FILE);
    let has_profile = names.iter().any(|name| name == PROFILE_TRANSITION_FILE);
    ensure!(
        !has_ca || !has_profile,
        "public bundle transition types conflict"
    );
    ensure!(
        !names
            .iter()
            .any(|entry| entry == crate::floor_profile::DELIVERY_FILE)
            || names
                .iter()
                .any(|entry| entry == crate::floor_profile::FLOOR_FILE),
        "floor publication requires its document"
    );
    ensure!(
        accepted_bundle_names(&names),
        "public bundle requires exactly bundle.json and three CA files"
    );
    let payload = [
        read_public(&directory.join(MEMBERS[0]))?,
        read_public(&directory.join(MEMBERS[1]))?,
        read_public(&directory.join(MEMBERS[2]))?,
        read_public(&directory.join(MEMBERS[3]))?,
    ];
    let profile = validate_profile_with_capability(&payload[0], sfu_capability)?;
    for bytes in &payload[1..] {
        validate_ca(bytes)?;
    }
    enrollment::validate_device_ca(&payload[3])?;
    let member_pins = MEMBERS
        .iter()
        .zip(&payload)
        .map(|(name, bytes)| ((*name).to_owned(), hex::encode(Sha256::digest(bytes))))
        .collect();
    let digest = crate::floor_profile::digest(directory, &payload)?;
    Ok((profile, digest, member_pins))
}

pub fn profile_digest(bundle: &Path) -> Result<String> {
    crate::floor_profile::digest(
        bundle,
        &[
            read_public(&bundle.join(MEMBERS[0]))?,
            read_public(&bundle.join(MEMBERS[1]))?,
            read_public(&bundle.join(MEMBERS[2]))?,
            read_public(&bundle.join(MEMBERS[3]))?,
        ],
    )
}

/// Exact snapshot names, including the optional floor publication files.
/// A CA transition and a profile transition cannot coexist. The unsigned
/// `carrier-idle.json` is never a member of this public snapshot.
pub(super) fn accepted_bundle_names(names: &[std::ffi::OsString]) -> bool {
    let mut expected: Vec<std::ffi::OsString> = MEMBERS.iter().map(|name| (*name).into()).collect();
    for extra in [CA_TRANSITION_FILE, PROFILE_TRANSITION_FILE] {
        let extra = std::ffi::OsString::from(extra);
        if names.iter().any(|name| name == &extra) {
            expected.push(extra);
        }
    }
    if expected.len() > MEMBERS.len() + 1 {
        // CA rotation and a same-CA profile transition are mutually exclusive.
        return false;
    }
    for name in [
        crate::floor_profile::FLOOR_FILE,
        crate::floor_profile::DELIVERY_FILE,
    ] {
        if names.iter().any(|entry| entry == name) {
            expected.push(name.into());
        }
    }
    if names
        .iter()
        .any(|entry| entry == crate::floor_profile::DELIVERY_FILE)
        && !names
            .iter()
            .any(|entry| entry == crate::floor_profile::FLOOR_FILE)
    {
        return false;
    }
    expected.sort();
    let mut got = names.to_vec();
    got.sort();
    got == expected
}
