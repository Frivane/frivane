//! Test-only default isolation: one owner per runtime, also across spawned tasks.
use super::*;
use std::{collections::HashMap, sync::Mutex};

pub(super) fn current() -> Owner {
    static OWNERS: OnceLock<Mutex<HashMap<tokio::runtime::Id, Owner>>> = OnceLock::new();
    OWNERS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap()
        .entry(tokio::runtime::Handle::current().id())
        .or_insert_with(|| Owner::new(ACTIVE, WAITING))
        .clone()
}
