//! Only four image states and three deletion states arise from our syscalls.
use super::{
    authority::Check,
    error, need,
    owner::{Owner, Pending, Record},
    store::{Proof, Store},
    Result,
};

#[derive(Debug, PartialEq)]
pub(super) enum ImageStep {
    Exchange,
    RemoveOld,
    Complete,
    Rebuild,
}
pub(super) fn image_step(
    current: Option<&Record>,
    temporary: Option<&Record>,
    old: &Record,
    new: &Record,
) -> Result<ImageStep> {
    match (current, temporary) {
        (Some(a), Some(b)) if a == old && b == new => Ok(ImageStep::Exchange),
        (Some(a), Some(b)) if a == new && b == old => Ok(ImageStep::RemoveOld),
        (Some(a), None) if a == new => Ok(ImageStep::Complete),
        (Some(a), None) if a == old => Ok(ImageStep::Rebuild),
        _ => Err(error("policy_pending_changed")),
    }
}
#[derive(Debug, PartialEq)]
pub(super) enum UnlinkStep {
    Quarantine,
    Remove,
    Complete,
}
pub(super) fn unlink_step(
    current: Option<&Record>,
    temporary: Option<&Record>,
    old: &Record,
) -> Result<UnlinkStep> {
    match (current, temporary) {
        (Some(a), None) if a == old => Ok(UnlinkStep::Quarantine),
        (None, Some(a)) if a == old => Ok(UnlinkStep::Remove),
        (None, None) => Ok(UnlinkStep::Complete),
        _ => Err(error("policy_pending_changed")),
    }
}
fn optional(store: &Store, path: &str) -> Result<Option<Proof>> {
    if store.absent(path)? {
        Ok(None)
    } else {
        store.read(path, 128 << 20, None).map(Some)
    }
}

pub(super) fn recover(store: &Store, owner: &mut Owner, authority: &impl Check) -> Result<()> {
    let Some(pending) = owner.pending.clone() else {
        return Ok(());
    };
    match pending {
        Pending::Image {
            kernel,
            temporary,
            old,
            new,
        } => {
            let path = format!("/boot/initrd.img-{kernel}");
            let current = optional(store, &path)?;
            let temp = optional(store, &temporary)?;
            let step = image_step(
                current.as_ref().map(Record::of).as_ref(),
                temp.as_ref().map(Record::of).as_ref(),
                &old,
                &new,
            )?;
            if step == ImageStep::Exchange {
                // Both exact records are checked again immediately before rename.
                need(
                    old.matches(current.as_ref().unwrap()) && new.matches(temp.as_ref().unwrap()),
                    "policy_pending_changed",
                )?;
                store.exchange(&path, &temporary, authority)?;
            }
            if matches!(step, ImageStep::Exchange | ImageStep::RemoveOld) {
                store.remove(&temporary, old.stamp, &old.sha256, old.mode, authority)?;
            }
            // Rebuild means SIGKILL lost the still-anonymous candidate before link.
        }
        Pending::Unlink {
            path,
            temporary,
            old,
        } => {
            let current = optional(store, &path)?;
            let temp = optional(store, &temporary)?;
            let step = unlink_step(
                current.as_ref().map(Record::of).as_ref(),
                temp.as_ref().map(Record::of).as_ref(),
                &old,
            )?;
            if step == UnlinkStep::Quarantine {
                store.rename(&path, &temporary, current.as_ref().unwrap(), authority)?;
            }
            if matches!(step, UnlinkStep::Quarantine | UnlinkStep::Remove) {
                store.remove(&temporary, old.stamp, &old.sha256, old.mode, authority)?;
            }
        }
    }
    owner.pending = None;
    owner.save(store, authority)
}
