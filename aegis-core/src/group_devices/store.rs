//! Каталог состояния сервера группы: список, нижняя граница, места.
//!
//! Сначала пишется список, потом граница: после сбоя между ними граница при
//! загрузке поднимается до ревизии списка. Список ниже границы не загружается.
use super::signed::MAX_DOCUMENT_BYTES;
use super::slots::SlotBook;
use super::state::GroupState;
use super::{Error, Result};
use crate::owner_center::OwnerPublic;
use std::io::Read;
use std::path::{Path, PathBuf};

const LIST_FILE: &str = "device-list.json";
const FLOOR_FILE: &str = "device-list.floor";
const SLOTS_FILE: &str = "device-slots.json";
const MAX_SLOTS_BYTES: usize = 256 * 1024;
const MAX_FLOOR_BYTES: usize = 20;

#[derive(Clone, Debug)]
pub struct GroupStore {
    dir: PathBuf,
}

impl GroupStore {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        if !dir.is_absolute() {
            return Err(Error::Store("group_state_dir_not_absolute"));
        }
        Ok(Self { dir })
    }

    pub fn load(&self, owner: OwnerPublic) -> Result<GroupState> {
        let floor = match read_bounded(&self.dir.join(FLOOR_FILE), MAX_FLOOR_BYTES)? {
            None => 0,
            Some(bytes) => parse_floor(&bytes)?,
        };
        let list = read_bounded(&self.dir.join(LIST_FILE), MAX_DOCUMENT_BYTES)?;
        let slots = match read_bounded(&self.dir.join(SLOTS_FILE), MAX_SLOTS_BYTES)? {
            None => SlotBook::default(),
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| Error::Format)?,
        };
        GroupState::restore(owner, list.as_deref(), floor, slots)
    }

    pub fn save(&self, state: &GroupState) -> Result<()> {
        if let Some(list) = state.list() {
            write(&self.dir.join(LIST_FILE), list.bytes())?;
        }
        write(
            &self.dir.join(FLOOR_FILE),
            state.floor().to_string().as_bytes(),
        )?;
        let slots = serde_json::to_vec(state.slots()).map_err(|_| Error::Format)?;
        write(&self.dir.join(SLOTS_FILE), &slots)
    }
}

fn parse_floor(bytes: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Format)?;
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(Error::Format);
    }
    text.parse().map_err(|_| Error::Format)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Store("group_state_unreadable")),
    };
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Store("group_state_unreadable"))?;
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    Ok(Some(bytes))
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::state_secret::write_private_file(path, bytes)
        .map_err(|_| Error::Store("group_state_write_failed"))
}
