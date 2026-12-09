//! Compiled roster validation, shared by product admission and release gates.
use crate::key_id;

#[derive(Clone, Copy, Debug)]
pub struct ReleaseKey<'a> {
    pub public: [u8; 32],
    /// Пара закрепляется одной записью. None сохраняет классический переходный режим.
    pub mldsa65: Option<&'a [u8; crate::mldsa65::PUBLIC_KEY_LEN]>,
    pub fingerprint: &'a str,
}

pub(crate) fn validate(keys: &[ReleaseKey<'_>]) -> Result<(), &'static str> {
    for (index, key) in keys.iter().enumerate() {
        if key.public == [0; 32]
            || key
                .mldsa65
                .is_some_and(|public| *public == [0; crate::mldsa65::PUBLIC_KEY_LEN])
            || key.fingerprint != key_id(&key.public)
            || keys[..index].iter().any(|old| old.public == key.public)
        {
            return Err("invalid own-server release key roster");
        }
    }
    Ok(())
}

pub(crate) fn require_key(keys: &[ReleaseKey<'_>], public: &[u8; 32]) -> Result<(), &'static str> {
    validate(keys)?;
    if *public != [0; 32] && keys.iter().any(|key| key.public == *public) {
        return Ok(());
    }
    Err("own-server release key is not provisioned or not trusted")
}

pub(crate) fn gate(
    keys: &[ReleaseKey<'_>],
    public: &[u8; 32],
    laboratory: bool,
) -> Result<(), &'static str> {
    if laboratory {
        return Err("laboratory build cannot pass own-server release gate");
    }
    require_key(keys, public)
}

pub(crate) fn default_key(keys: &[ReleaseKey<'_>]) -> Result<[u8; 32], &'static str> {
    validate(keys)?;
    keys.first()
        .map(|key| key.public)
        .ok_or("owner release key ceremony is pending")
}

#[cfg(test)]
mod tests;
