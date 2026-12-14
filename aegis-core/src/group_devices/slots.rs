//! Места для новых устройств: закрепление ключа по одноразовому коду.
//!
//! Первое закрепление побеждает. Другое закрепление того же места, увиденное
//! этим сервером или пришедшее от соседа, сжигает место: не пускаются оба
//! ключа, а сервер хранит запись о расхождении для владельца. Место живёт до
//! своего `expires_at` (не дольше 7 дней) и пока список не истёк. Ключ,
//! который владелец внёс в список своей подписью, место больше не использует.
use super::list::{slot_code_sha256, DeviceList, SlotEntry, MAX_ENTRIES};
use super::{hex32, Result};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub const SLOT_CODE_LEN: usize = 32;
/// Неверных кодов на ещё не закреплённое место, после которых оно сгорает.
/// Сожжённое место уходит соседям при сверке, как и сожжённое расхождением.
pub const SLOT_MAX_FAILURES: u8 = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub device_id: String,
    pub spki_sha256: String,
    pub claimed_at: u64,
}

/// Два разных ключа на одном месте. Владелец видит обе стороны.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conflict {
    pub device_id: String,
    pub first_spki_sha256: String,
    pub second_spki_sha256: String,
    pub seen_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// Ключ закреплён за местом этим сервером.
    Bound,
    /// Тот же ключ уже закреплён: повтор не меняет ничего.
    AlreadyBound,
    /// Место сожжено вторым, другим ключом.
    Burned,
    /// Нет такого живого места, код не тот или ключ уже занят.
    Refused,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotBook {
    bindings: Vec<Binding>,
    burned: Vec<String>,
    conflicts: Vec<Conflict>,
    /// Неверные коды по местам на этом сервере (не передаются соседям).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    failures: Vec<(String, u8)>,
}

impl SlotBook {
    pub fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    pub fn burned(&self) -> &[String] {
        &self.burned
    }

    pub fn conflicts(&self) -> &[Conflict] {
        &self.conflicts
    }

    pub(super) fn check(&self) -> Result<()> {
        if self.bindings.len() > MAX_ENTRIES
            || self.burned.len() > MAX_ENTRIES
            || self.conflicts.len() > MAX_ENTRIES
            || self.failures.len() > MAX_ENTRIES
        {
            return Err(super::Error::Limit);
        }
        for binding in &self.bindings {
            hex32(&binding.spki_sha256)?;
        }
        Ok(())
    }

    fn live_slot<'a>(
        &self,
        list: &'a DeviceList,
        device_id: &str,
        now: u64,
    ) -> Option<&'a SlotEntry> {
        list.slot(device_id).filter(|slot| {
            now < slot.expires_at
                && now < list.expires_at
                && !self.burned.iter().any(|id| id == device_id)
        })
    }

    fn key_taken(&self, list: &DeviceList, spki: &[u8; 32], device_id: &str) -> bool {
        let text = hex::encode(spki);
        list.entry_by_spki(spki).is_some()
            || self
                .bindings
                .iter()
                .any(|b| b.spki_sha256 == text && b.device_id != device_id)
    }

    /// Заявка устройства на этом сервере. Код сравнивается за постоянное время.
    pub fn claim(
        &mut self,
        list: &DeviceList,
        device_id: &str,
        code: &[u8; SLOT_CODE_LEN],
        spki: &[u8; 32],
        now: u64,
    ) -> ClaimOutcome {
        let Some(slot) = self.live_slot(list, device_id, now) else {
            return ClaimOutcome::Refused;
        };
        let Ok(expected) = hex32(&slot.code_sha256) else {
            return ClaimOutcome::Refused;
        };
        if !bool::from(slot_code_sha256(code)[..].ct_eq(&expected[..])) {
            return self.wrong_code(device_id);
        }
        if self.key_taken(list, spki, device_id) {
            return ClaimOutcome::Refused;
        }
        let binding = Binding {
            device_id: device_id.to_owned(),
            spki_sha256: hex::encode(spki),
            claimed_at: now,
        };
        self.place(binding, now)
    }

    /// Снимает закрепление `device_id` за ключом `spki`, которое не удалось
    /// сохранить. Чужое закрепление того же места не трогает.
    pub fn withdraw(&mut self, device_id: &str, spki: &[u8; 32]) -> bool {
        let spki = hex::encode(spki);
        let before = self.bindings.len();
        self.bindings
            .retain(|b| !(b.device_id == device_id && b.spki_sha256 == spki));
        self.bindings.len() != before
    }

    /// Закрепление, пришедшее от соседа. Код сосед уже проверил; здесь важно
    /// только, совпадает ли ключ с нашим закреплением того же места.
    pub fn merge_binding(&mut self, list: &DeviceList, remote: &Binding, now: u64) -> ClaimOutcome {
        let Ok(spki) = hex32(&remote.spki_sha256) else {
            return ClaimOutcome::Refused;
        };
        if self.live_slot(list, &remote.device_id, now).is_none()
            || self.key_taken(list, &spki, &remote.device_id)
        {
            return ClaimOutcome::Refused;
        }
        let binding = Binding {
            claimed_at: remote.claimed_at.min(now),
            ..remote.clone()
        };
        self.place(binding, now)
    }

    /// Перебор кода: место, ещё не закреплённое, сгорает на
    /// [`SLOT_MAX_FAILURES`]-й ошибке. Закреплённое место не трогается:
    /// подбор ему ничего не даёт, а сжечь чужое закрепление нельзя.
    fn wrong_code(&mut self, device_id: &str) -> ClaimOutcome {
        if self.binding(device_id).is_some() {
            return ClaimOutcome::Refused;
        }
        let count = match self.failures.iter_mut().find(|(id, _)| id == device_id) {
            Some((_, count)) => {
                *count = count.saturating_add(1);
                *count
            }
            None => {
                if self.failures.len() == MAX_ENTRIES {
                    self.failures.remove(0);
                }
                self.failures.push((device_id.to_owned(), 1));
                1
            }
        };
        if count >= SLOT_MAX_FAILURES {
            self.burn(device_id);
            return ClaimOutcome::Burned;
        }
        ClaimOutcome::Refused
    }

    /// Копия для соседа: без счётчиков неверных кодов этого сервера.
    pub(super) fn shared(&self) -> Self {
        Self {
            failures: Vec::new(),
            ..self.clone()
        }
    }

    pub fn failures(&self, device_id: &str) -> u8 {
        self.failures
            .iter()
            .find(|(id, _)| id == device_id)
            .map_or(0, |(_, count)| *count)
    }

    fn place(&mut self, binding: Binding, now: u64) -> ClaimOutcome {
        match self
            .bindings
            .iter_mut()
            .find(|b| b.device_id == binding.device_id)
        {
            None => {
                self.bindings.push(binding);
                ClaimOutcome::Bound
            }
            Some(existing) if existing.spki_sha256 == binding.spki_sha256 => {
                existing.claimed_at = existing.claimed_at.min(binding.claimed_at);
                ClaimOutcome::AlreadyBound
            }
            Some(existing) => {
                let conflict = Conflict {
                    device_id: binding.device_id.clone(),
                    first_spki_sha256: existing.spki_sha256.clone(),
                    second_spki_sha256: binding.spki_sha256,
                    seen_at: now,
                };
                self.burn(&binding.device_id);
                if self.conflicts.len() == MAX_ENTRIES {
                    self.conflicts.remove(0);
                }
                self.conflicts.push(conflict);
                ClaimOutcome::Burned
            }
        }
    }

    /// Сосед сообщил, что место сожжено. Принимается только для места из списка.
    pub fn merge_burned(&mut self, list: &DeviceList, device_id: &str) -> bool {
        if list.slot(device_id).is_none() || self.burned.iter().any(|id| id == device_id) {
            return false;
        }
        self.burn(device_id);
        true
    }

    fn burn(&mut self, device_id: &str) {
        self.bindings.retain(|b| b.device_id != device_id);
        if !self.burned.iter().any(|id| id == device_id) {
            self.burned.push(device_id.to_owned());
        }
    }

    /// После новой ревизии: места, которых больше нет в списке, владелец уже
    /// решил (внёс ключ или убрал место). Записи о расхождениях остаются.
    pub(super) fn retain(&mut self, list: &DeviceList) {
        self.bindings.retain(|b| {
            list.slot(&b.device_id).is_some()
                && hex32(&b.spki_sha256).is_ok_and(|spki| list.entry_by_spki(&spki).is_none())
        });
        self.burned.retain(|id| list.slot(id).is_some());
        self.failures.retain(|(id, _)| list.slot(id).is_some());
    }

    /// Устройство, чей ключ закреплён за живым местом.
    pub fn admitted(&self, list: &DeviceList, spki: &[u8; 32], now: u64) -> Option<&str> {
        let text = hex::encode(spki);
        self.bindings
            .iter()
            .find(|b| b.spki_sha256 == text)
            .filter(|b| self.live_slot(list, &b.device_id, now).is_some())
            .map(|b| b.device_id.as_str())
    }

    pub fn binding(&self, device_id: &str) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.device_id == device_id)
    }
}
