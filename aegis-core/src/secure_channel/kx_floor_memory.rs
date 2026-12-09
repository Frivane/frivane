//! Accepted signed facts and the one-way activation observation. Serialized by
//! the gate's separate durable store before any admission decision escapes.
use super::{rejected, KxFloor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionMemory {
    accepted: Option<KxFloor>,
    transcript_sha256: Option<String>,
    previous: Option<KxFloor>,
    activated_at: Option<u64>,
    observed_now: u64,
}

impl RevisionMemory {
    pub fn accept(&mut self, bytes: &[u8], ca_pem: &[u8], now: u64) -> io::Result<u8> {
        self.stage(bytes, ca_pem, now)?;
        let effective = self.effective(now)?;
        // A latched revision ignores backward time, while expiry remains a
        // closed refusal. The previous overlap statement has its own window.
        if self.observed_now >= effective.not_after_unix_secs {
            return Err(rejected());
        }
        Ok(effective.minimum)
    }

    pub(super) fn stage(&mut self, bytes: &[u8], ca_pem: &[u8], now: u64) -> io::Result<()> {
        self.observe(now);
        let next = KxFloor::parse(bytes)?;
        next.verify_pending(ca_pem, self.observed_now)?;
        let hash = transcript_hash(&next)?;
        if let Some(old) = &self.accepted {
            if next.ca_sha256 != old.ca_sha256
                || next.revision < old.revision
                || (next.revision == old.revision && self.transcript_sha256.as_ref() != Some(&hash))
            {
                return Err(rejected());
            }
        }
        if self.accepted.as_ref().map(|old| old.revision) != Some(next.revision) {
            self.previous = self.effective(now).ok().cloned();
            self.activated_at = None;
            self.accepted = Some(next);
            self.transcript_sha256 = Some(hash);
        }
        self.observe(now);
        Ok(())
    }

    pub(super) fn observe(&mut self, now: u64) {
        self.observed_now = self.observed_now.max(now);
        if let Some(current) = &self.accepted {
            if current.minimum == 1 && self.observed_now >= current.not_before_unix_secs {
                self.activated_at.get_or_insert(self.observed_now);
                self.previous = None;
            }
        }
    }

    /// An unread document cannot enable a rollback. Only a restrictive latch
    /// or expiry of already authenticated facts needs a durable error mark.
    pub(super) fn observe_read_failure(&mut self, now: u64) -> bool {
        let Some(current) = &self.accepted else {
            return false;
        };
        let activates_one = current.minimum == 1
            && self.activated_at.is_none()
            && now >= current.not_before_unix_secs;
        let expires = now >= current.not_after_unix_secs
            || self
                .previous
                .as_ref()
                .is_some_and(|previous| now >= previous.not_after_unix_secs);
        if now <= self.observed_now || !(activates_one || expires) {
            return false;
        }
        self.observe(now);
        true
    }

    fn effective(&self, now: u64) -> io::Result<&KxFloor> {
        let current = self.accepted.as_ref().ok_or_else(rejected)?;
        // Only byte 1 latches. Byte 0 requires this verified call's own clock;
        // retain the previous floor across both successful and failed jumps.
        if self.activated_at.is_some() || now >= current.not_before_unix_secs {
            Ok(current)
        } else {
            self.previous.as_ref().ok_or_else(rejected)
        }
    }

    pub(super) fn validate(&self, ca_pem: &[u8]) -> io::Result<()> {
        let Some(current) = &self.accepted else {
            return if self.transcript_sha256.is_none()
                && self.previous.is_none()
                && self.activated_at.is_none()
            {
                Ok(())
            } else {
                Err(rejected())
            };
        };
        current.verify_signature(ca_pem)?;
        if self.transcript_sha256.as_ref() != Some(&transcript_hash(current)?) {
            return Err(rejected());
        }
        if let Some(at) = self.activated_at {
            if current.minimum != 1 || at < current.not_before_unix_secs || at > self.observed_now {
                return Err(rejected());
            }
        }
        if let Some(previous) = &self.previous {
            previous.verify_signature(ca_pem)?;
            if previous.revision >= current.revision || self.activated_at.is_some() {
                return Err(rejected());
            }
        }
        Ok(())
    }
}

fn transcript_hash(statement: &KxFloor) -> io::Result<String> {
    Ok(hex::encode(Sha256::digest(statement.transcript()?)))
}
