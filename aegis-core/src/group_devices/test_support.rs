use super::{sign, DeviceEntry, DeviceList, GroupState, Role, SlotEntry};
use crate::owner_center::{GroupPolicy, OwnerCenter, DAY_SECS};

pub const NOW: u64 = 1_800_000_000;

pub fn owner() -> OwnerCenter {
    OwnerCenter::for_tests(GroupPolicy::default()).unwrap()
}

pub fn spki(n: u8) -> [u8; 32] {
    [n; 32]
}

pub fn device(id: &str, key: u8) -> DeviceEntry {
    DeviceEntry {
        device_id: id.into(),
        spki_sha256: hex::encode(spki(key)),
        role: Role::Device,
        revoked: false,
    }
}

pub fn server(id: &str, key: &[u8; 32]) -> DeviceEntry {
    DeviceEntry {
        device_id: id.into(),
        spki_sha256: hex::encode(key),
        role: Role::Server,
        revoked: false,
    }
}

pub fn code(n: u8) -> [u8; 32] {
    [n ^ 0x5a; 32]
}

pub fn slot(id: &str, code: &[u8; 32], expires_at: u64) -> SlotEntry {
    SlotEntry {
        device_id: id.into(),
        code_sha256: hex::encode(super::slot_code_sha256(code)),
        expires_at,
    }
}

pub fn draft(center: &OwnerCenter, revision: u64) -> DeviceList {
    DeviceList::draft(center.group_id(), revision, NOW, center.policy())
}

/// Ревизия с одним устройством `phone` (ключ 1) и местом `tablet` на 7 дней.
pub fn basic(center: &OwnerCenter, revision: u64) -> DeviceList {
    let mut list = draft(center, revision);
    list.devices.push(device("phone", 1));
    list.slots
        .push(slot("tablet", &code(2), NOW + 7 * DAY_SECS));
    list
}

pub fn signed(center: &OwnerCenter, list: &DeviceList) -> Vec<u8> {
    sign(center, list).unwrap()
}

pub fn state(center: &OwnerCenter, list: &DeviceList) -> GroupState {
    let mut state = GroupState::new(center.public().unwrap());
    state.accept(&signed(center, list), NOW).unwrap();
    state
}
