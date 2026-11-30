//! One reviewed local kernel. Original boot bytes are restored only at the end.
use super::{
    authority::{Authority, Check},
    error, host, io, need, owned,
    owner::{Backup, Image, Owner, Pending, Record, BACKUP, MANIFEST},
    recovery,
    store::{nonce, Stamp, Store},
    Result,
};
use crate::debian13::{archive, host as facts, sources::digest};
use serde_json::{json, Value};

fn image_path(owner: &Owner) -> String {
    format!("/boot/initrd.img-{}", owner.kernel)
}
fn check_program(owner: &Owner, program: &[u8]) -> Result<()> {
    need(
        owner.program_sha256 == digest(program),
        "policy_program_changed",
    )
}

/// A finished inverse does not pin the helper. The next opt-in starts a new
/// owner and may carry a newer release executable. An open or unfinished
/// phase still requires the installed hash.
pub(super) fn pins_installed_program(phase: &str) -> bool {
    !matches!(phase, "removed" | "rolled_back")
}
fn directories(store: &Store, authority: &impl Check) -> Result<()> {
    for (path, mode) in [
        ("/var/lib/aegis-install", 0o755),
        (BACKUP, 0o700),
        ("/usr/lib/aegis", 0o755),
        (owned::DIRECTORY, 0o755),
    ] {
        store.mkdir(path, mode, authority)?;
    }
    Ok(())
}
fn verify_archive(store: &Store, owner: &Owner, program: &[u8], path: &str) -> Result<usize> {
    let record = owner
        .images
        .get(&owner.kernel)
        .ok_or_else(|| error("policy_image_missing"))?;
    let image = store.read(path, 128 << 20, Some(0o644))?;
    need(image.hash == record.sha256, "policy_image_changed")?;
    let mut host = host::qualify(program, false)?;
    let entries = archive::decode(&mut host, &image.bytes)?;
    archive::verify(&mut host, &entries, &owner.kernel, &record.nonce, program)?;
    // Re-read the named source after all archive/source checks.
    let after = store.read(path, 128 << 20, Some(0o644))?;
    need(
        after.stamp == image.stamp && after.hash == image.hash,
        "policy_image_changed",
    )?;
    Ok(entries.len())
}
fn original(store: &Store, owner: &Owner) -> Result<Vec<u8>> {
    let path = image_path(owner);
    let hash = owner
        .before
        .get(&path)
        .ok_or_else(|| error("policy_owner"))?;
    let proof = if let Some(backup) = owner.backups.get(&owner.kernel) {
        store.read(&backup.path, 128 << 20, Some(0o600))?
    } else {
        store.read(&path, 128 << 20, Some(0o644))?
    };
    need(&proof.hash == hash, "policy_backup_changed")?;
    Ok(proof.bytes)
}
fn publish_image(
    store: &Store,
    owner: &mut Owner,
    bytes: &[u8],
    program: &[u8],
    authority: &impl Check,
) -> Result<()> {
    let path = image_path(owner);
    let old = store.read(&path, 128 << 20, Some(0o644))?;
    if old.hash == digest(bytes) {
        return Ok(());
    }
    let file = store.prepare(&path, bytes, 0o644, authority)?;
    let new = Record {
        stamp: Stamp::of(&file)?,
        sha256: digest(bytes),
        mode: 0o644,
    };
    let temporary = format!("/boot/.aegis-d13-image-{}", nonce()?);
    owner.pending = Some(Pending::Image {
        kernel: owner.kernel.clone(),
        temporary: temporary.clone(),
        old: Record::of(&old),
        new,
    });
    owner.save(store, authority)?;
    store.link(&file, &temporary, authority)?;
    if owner.phase == "building" {
        verify_archive(store, owner, program, &temporary)?;
    }
    recovery::recover(store, owner, authority)
}
fn remove_owned(store: &Store, owner: &mut Owner, authority: &impl Check) -> Result<()> {
    for path in owned::PATHS {
        if store.absent(path)? {
            continue;
        }
        let proof = store.read(path, 32 << 20, Some(owned::mode(path)?))?;
        need(
            owner.owned.get(*path) == Some(&proof.hash),
            "policy_owned_changed",
        )?;
        let parent = path.rsplit_once('/').ok_or_else(|| error("policy_path"))?.0;
        owner.pending = Some(Pending::Unlink {
            path: path.to_string(),
            temporary: format!("{parent}/.d13-unlink-{}", nonce()?),
            old: Record::of(&proof),
        });
        owner.save(store, authority)?;
        recovery::recover(store, owner, authority)?;
    }
    Ok(())
}

pub(super) fn preflight(program: &[u8], release_root: &str) -> Result<Value> {
    super::release::verify(release_root, program)?;
    let host = host::qualify(program, true)?;
    let store = Store::system()?;
    let inputs = host::inputs(&store, &host.receipt.kernel)?;
    host::inventory(&store)?;
    if let Some(owner) = Owner::load(&store)? {
        if pins_installed_program(owner.phase.as_str()) {
            check_program(&owner, program)?;
        } else {
            let raw = store.read(MANIFEST, 4 << 20, Some(0o600))?.bytes;
            super::completed(&store.root, &raw).map_err(|_| error("policy_inverse_incomplete"))?;
        }
        host::same_inputs(&store, &owner)?;
        host::verify_owned(
            &store,
            &owner,
            owner.phase == "building" || !pins_installed_program(owner.phase.as_str()),
        )?;
    } else {
        for path in owned::PATHS {
            need(store.absent(path)?, "policy_foreign_file")?;
        }
    }
    Ok(
        json!({"class":"local_provable","boot_profile":super::super::PROFILE,
        "config_sha256":digest(&io(serde_json::to_vec(&inputs),"policy_encoding")?),"status":"qualified"}),
    )
}

pub(super) fn apply(
    store: &Store,
    authority: &Authority,
    program: &[u8],
    release_root: &str,
) -> Result<Value> {
    preflight(program, release_root)?;
    let host = host::qualify(program, true)?;
    let kernel = host.receipt.kernel.clone();
    drop(host);
    let before = host::inputs(store, &kernel)?;
    let mut owner = match Owner::load(store)? {
        Some(owner) if matches!(owner.phase.as_str(), "removed" | "rolled_back") => {
            super::completed(
                &store.root,
                &store.read(MANIFEST, 4 << 20, Some(0o600))?.bytes,
            )
            .map_err(|_| error("policy_inverse_incomplete"))?;
            Owner::create(program, &kernel, before)?
        }
        Some(owner) => owner,
        None => Owner::create(program, &kernel, before)?,
    };
    check_program(&owner, program)?;
    need(
        owner.kernel == kernel
            && matches!(
                owner.phase.as_str(),
                "building" | "awaiting_reboot" | "active"
            ),
        "policy_phase",
    )?;
    recovery::recover(store, &mut owner, authority)?;
    if owner.phase != "building" {
        host::same_inputs(store, &owner)?;
        host::verify_owned(store, &owner, false)?;
        verify_archive(store, &owner, program, &image_path(&owner))?;
        return Ok(json!({"status":"reboot_required","boot_profile":super::super::PROFILE}));
    }
    let original = original(store, &owner)?;
    let generation = owner
        .images
        .get(&kernel)
        .map(|image| image.nonce.clone())
        .unwrap_or(nonce()?);
    let mut host = host::qualify(program, true)?;
    let entries = archive::decode(&mut host, &original)?;
    let entries = archive::prepare(&mut host, entries, &kernel, &generation, program)?;
    let bytes = archive::newc::encode(&entries)?;
    drop(host);
    directories(store, authority)?;
    owner.save(store, authority)?;
    let path = super::owner::backup_path(&kernel)?;
    store.atomic(&path, &original, 0o600, None, authority)?;
    owner.backups.insert(
        kernel.clone(),
        Backup {
            path,
            sha256: digest(&original),
        },
    );
    owner.images.insert(
        kernel.clone(),
        Image {
            nonce: generation,
            sha256: digest(&bytes),
            original_sha256: digest(&original),
            archive_projection_sha256: digest(&bytes),
        },
    );
    owner.save(store, authority)?;
    for (path, (body, mode)) in owned::payloads(program)? {
        store.atomic(&path, &body, mode, None, authority)?;
    }
    host::same_inputs(store, &owner)?;
    publish_image(store, &mut owner, &bytes, program, authority)?;
    host::verify_owned(store, &owner, false)?;
    verify_archive(store, &owner, program, &image_path(&owner))?;
    owner.phase = "awaiting_reboot".into();
    owner.save(store, authority)?;
    Ok(
        json!({"status":"reboot_required","boot_profile":super::super::PROFILE,
        "kernel":kernel,"private_backups_retained":true}),
    )
}

/// Keep the exact program until the inverse is complete. An interrupted one
/// may have unlinked its installed copy already.
pub(super) fn retain(store: &Store, program: &[u8], authority: &impl Check) -> Result<()> {
    let stale = if store.absent(owned::RETAINED)? {
        None
    } else {
        Some(store.read(owned::RETAINED, 32 << 20, Some(0o755))?.hash)
    };
    store.atomic(owned::RETAINED, program, 0o755, stale.as_deref(), authority)
}

pub(super) fn discard(store: &Store, authority: &impl Check) -> Result<()> {
    if store.absent(owned::RETAINED)? {
        return Ok(());
    }
    let proof = store.read(owned::RETAINED, 32 << 20, Some(0o755))?;
    store.remove(
        owned::RETAINED,
        proof.stamp,
        &proof.hash,
        proof.mode,
        authority,
    )
}

/// The recorded interrupted step comes first: its own quarantine name is not a
/// foreign file. Recovery touches only the exact recorded inode and name.
pub(super) fn settle(store: &Store, owner: &mut Owner, authority: &impl Check) -> Result<()> {
    recovery::recover(store, owner, authority)?;
    host::verify_owned(store, owner, true)
}

pub(super) fn inverse(
    store: &Store,
    authority: &Authority,
    program: &[u8],
    rollback: bool,
) -> Result<Value> {
    let Some(mut owner) = Owner::load(store)? else {
        return Ok(json!({"status":"absent"}));
    };
    check_program(&owner, program)?;
    host::same_inputs(store, &owner)?;
    retain(store, program, authority)?;
    settle(store, &mut owner, authority)?;
    let original = original(store, &owner)?;
    let current = store.read(&image_path(&owner), 128 << 20, Some(0o644))?;
    need(
        current.hash == digest(&original)
            || owner
                .images
                .get(&owner.kernel)
                .is_some_and(|image| image.sha256 == current.hash),
        "policy_image_changed",
    )?;
    owner.phase = if rollback {
        "rolling_back"
    } else {
        "uninstalling"
    }
    .into();
    owner.save(store, authority)?;
    remove_owned(store, &mut owner, authority)?;
    store.rmdir(owned::DIRECTORY, authority)?;
    store.rmdir("/usr/lib/aegis", authority)?;
    // No source-known helper/hook survives before ordinary boot bytes return.
    host::verify_owned(store, &owner, true)?;
    for path in owned::PATHS {
        need(store.absent(path)?, "policy_inverse_incomplete")?;
    }
    host::same_inputs(store, &owner)?;
    publish_image(store, &mut owner, &original, program, authority)?;
    need(
        store
            .read(&image_path(&owner), 128 << 20, Some(0o644))?
            .hash
            == digest(&original),
        "policy_backup_changed",
    )?;
    owner
        .uninstall_images
        .insert(owner.kernel.clone(), digest(&original));
    owner.phase = if rollback { "rolled_back" } else { "removed" }.into();
    owner.save(store, authority)?;
    super::completed(
        &store.root,
        &store.read(MANIFEST, 4 << 20, Some(0o600))?.bytes,
    )
    .map_err(|_| error("policy_inverse_incomplete"))?;
    discard(store, authority)?;
    Ok(
        json!({"status":owner.phase,"network_in_initrd_restored":true,"private_backups_retained":true}),
    )
}

pub(super) fn verify(program: &[u8], boot: bool) -> Result<Value> {
    let store = Store::system()?;
    let owner = Owner::load(&store)?.ok_or_else(|| error("policy_owner_missing"))?;
    check_program(&owner, program)?;
    need(
        super::boot::publishes_boot_marker(owner.phase.as_str(), owner.pending.is_some()),
        "policy_phase",
    )?;
    host::same_inputs(&store, &owner)?;
    host::verify_owned(&store, &owner, false)?;
    let leaves = verify_archive(&store, &owner, program, &image_path(&owner))?;
    io(crate::runtime::verify(), "policy_removal_custody")?;
    let image = &owner.images[&owner.kernel];
    if boot {
        need(
            owner.applied_boot_id != facts::boot_id()? && owner.kernel == facts::kernel()?,
            "policy_reboot_required",
        )?;
        need(
            store.read("/run/aegis-initrd-id", 128, Some(0o644))?.bytes
                == (image.nonce.clone() + "\n").as_bytes(),
            "policy_boot_identity",
        )?;
        let raw = facts::proc_read("/proc/cmdline", 8192)?;
        let text = std::str::from_utf8(&raw).map_err(|_| error("policy_boot_identity"))?;
        let values: Vec<_> = text
            .split_ascii_whitespace()
            .filter_map(|word| word.strip_prefix("BOOT_IMAGE="))
            .collect();
        need(
            values == [format!("/boot/vmlinuz-{}", owner.kernel)],
            "policy_boot_identity",
        )?;
    }
    Ok(
        json!({"image_profile_verified":true,"boot_profile":super::super::PROFILE,"kernel":owner.kernel,
        "initrd_sha256":image.sha256,"build_nonce":image.nonce,"checked_policy_files":leaves,
        "archive_projection_sha256":image.archive_projection_sha256,"public_source_sha256":digest(&io(serde_json::to_vec(&owner.before),"policy_encoding")?),
        "initramfs_network":"absent_verified","network_manager":"absent","boot_identity_verified":boot}),
    )
}
