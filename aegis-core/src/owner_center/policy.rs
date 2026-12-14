//! Параметры группы, которые выбирает владелец.
use super::{Error, Result};

pub const DAY_SECS: u64 = 24 * 60 * 60;

/// Срок подписанного списка устройств. Он же — предел, сколько отрезанный от
/// всех сервер может пускать отозванное устройство.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupPolicy {
    device_list_lifetime_secs: u64,
}

impl GroupPolicy {
    pub const DEFAULT_DEVICE_LIST_LIFETIME_SECS: u64 = 30 * DAY_SECS;
    /// Владелец может укоротить срок ради более строгого отзыва, но не ниже.
    pub const MIN_DEVICE_LIST_LIFETIME_SECS: u64 = DAY_SECS;
    pub const MAX_DEVICE_LIST_LIFETIME_SECS: u64 = 30 * DAY_SECS;

    pub fn new(device_list_lifetime_secs: u64) -> Result<Self> {
        if !(Self::MIN_DEVICE_LIST_LIFETIME_SECS..=Self::MAX_DEVICE_LIST_LIFETIME_SECS)
            .contains(&device_list_lifetime_secs)
        {
            return Err(Error::Policy);
        }
        Ok(Self {
            device_list_lifetime_secs,
        })
    }

    pub fn device_list_lifetime_secs(&self) -> u64 {
        self.device_list_lifetime_secs
    }

    /// Переподписывать, когда прошла половина срока.
    pub fn renew_after_secs(&self) -> u64 {
        self.device_list_lifetime_secs / 2
    }

    /// Предупреждать за 7 дней, при коротком сроке — за его половину.
    pub fn warn_before_secs(&self) -> u64 {
        (7 * DAY_SECS).min(self.device_list_lifetime_secs / 2)
    }
}

impl Default for GroupPolicy {
    fn default() -> Self {
        Self {
            device_list_lifetime_secs: Self::DEFAULT_DEVICE_LIST_LIFETIME_SECS,
        }
    }
}
