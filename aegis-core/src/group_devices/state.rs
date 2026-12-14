//! Состояние сервера группы: принятый список, нижняя граница ревизии, места.
use super::decision::{decide, Decision};
use super::list::CLOCK_SKEW_SECS;
use super::signed::{verify, VerifiedList};
use super::slots::{ClaimOutcome, SlotBook, SLOT_CODE_LEN};
use super::{Error, Result};
use crate::owner_center::{GroupId, OwnerPublic};
use std::sync::{Arc, RwLock};

pub type SharedState = Arc<RwLock<GroupState>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// Новая ревизия принята, нижняя граница поднята.
    New,
    /// Ровно та же ревизия, байт в байт.
    Same,
}

#[derive(Debug)]
pub struct GroupState {
    owner: OwnerPublic,
    list: Option<VerifiedList>,
    floor: u64,
    slots: SlotBook,
}

impl GroupState {
    pub fn new(owner: OwnerPublic) -> Self {
        Self {
            owner,
            list: None,
            floor: 0,
            slots: SlotBook::default(),
        }
    }

    pub fn shared(self) -> SharedState {
        Arc::new(RwLock::new(self))
    }

    pub fn owner(&self) -> &OwnerPublic {
        &self.owner
    }

    pub fn group_id(&self) -> GroupId {
        self.owner.group_id()
    }

    pub fn list(&self) -> Option<&VerifiedList> {
        self.list.as_ref()
    }

    pub fn revision(&self) -> u64 {
        self.list.as_ref().map_or(0, |v| v.list().revision)
    }

    pub fn floor(&self) -> u64 {
        self.floor
    }

    pub fn slots(&self) -> &SlotBook {
        &self.slots
    }

    /// Новая ревизия: подпись владельца, срок, не ниже нижней границы. Та же
    /// ревизия с другими байтами — отказ: двух разных списков одной ревизии
    /// у владельца не бывает.
    pub fn accept(&mut self, bytes: &[u8], now: u64) -> Result<Accepted> {
        let verified = verify(bytes, &self.owner)?;
        let list = verified.list();
        if list.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(Error::NotYetValid);
        }
        if now >= list.expires_at {
            return Err(Error::Expired);
        }
        if list.revision < self.floor {
            return Err(Error::Stale);
        }
        if let Some(current) = &self.list {
            let current_revision = current.list().revision;
            if list.revision == current_revision {
                return if verified.sha256() == current.sha256() {
                    Ok(Accepted::Same)
                } else {
                    Err(Error::Stale)
                };
            }
            if list.revision < current_revision {
                return Err(Error::Stale);
            }
        }
        self.install(verified);
        Ok(Accepted::New)
    }

    fn install(&mut self, verified: VerifiedList) {
        self.floor = self.floor.max(verified.list().revision);
        self.slots.retain(verified.list());
        self.list = Some(verified);
    }

    /// Загрузка с диска. Истёкший список остаётся (он хранит отзыв), но не
    /// пускает устройства. Список ниже сохранённой границы отбрасывается.
    pub(super) fn restore(
        owner: OwnerPublic,
        list: Option<&[u8]>,
        floor: u64,
        slots: SlotBook,
    ) -> Result<Self> {
        slots.check()?;
        let mut state = Self {
            owner,
            list: None,
            floor,
            slots,
        };
        if let Some(bytes) = list {
            let verified = verify(bytes, &state.owner)?;
            if verified.list().revision >= floor {
                state.install(verified);
            }
        }
        Ok(state)
    }

    pub fn decide(&self, spki: Option<&[u8; 32]>, now: u64) -> Decision {
        decide(self.list.as_ref(), &self.slots, spki, now)
    }

    /// Нужен уже в рукопожатии: только такой ключ получает явный отказ.
    pub fn is_listed_revoked(&self, spki: &[u8; 32]) -> bool {
        self.list
            .as_ref()
            .and_then(|v| v.list().entry_by_spki(spki))
            .is_some_and(|entry| entry.revoked)
    }

    pub fn claim(
        &mut self,
        device_id: &str,
        code: &[u8; SLOT_CODE_LEN],
        spki: &[u8; 32],
        now: u64,
    ) -> ClaimOutcome {
        match &self.list {
            Some(verified) => self
                .slots
                .claim(verified.list(), device_id, code, spki, now),
            None => ClaimOutcome::Refused,
        }
    }

    /// Снимает новое закрепление, которое не удалось сохранить: устройство
    /// получило отказ, и место остаётся свободным для повторной заявки.
    pub fn withdraw_claim(&mut self, device_id: &str, spki: &[u8; 32]) -> bool {
        self.slots.withdraw(device_id, spki)
    }

    /// Закрепления и сожжённые места соседа. Возвращает (новые, сожжённые).
    pub fn merge_slots(&mut self, remote: &SlotBook, now: u64) -> (usize, usize) {
        let Some(verified) = &self.list else {
            return (0, 0);
        };
        let list = verified.list();
        let (mut added, mut burned) = (0, 0);
        for binding in remote.bindings() {
            match self.slots.merge_binding(list, binding, now) {
                ClaimOutcome::Bound => added += 1,
                ClaimOutcome::Burned => burned += 1,
                ClaimOutcome::AlreadyBound | ClaimOutcome::Refused => {}
            }
        }
        for device_id in remote.burned() {
            if self.slots.merge_burned(list, device_id) {
                burned += 1;
            }
        }
        (added, burned)
    }
}
