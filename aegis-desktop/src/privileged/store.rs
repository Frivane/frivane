use crate::{model::State, secure::Directory, Result, STATE};
use std::path::Path;

pub struct Store {
    pub directory: Directory,
}

impl Store {
    pub fn open() -> Result<Self> {
        Ok(Self {
            directory: Directory::open(Path::new(STATE), 0, true)?,
        })
    }

    pub fn load(&self) -> Result<State> {
        match self.directory.read("state.json", 4096) {
            Ok(raw) => {
                let s: State = serde_json::from_slice(&raw)?;
                if !crate::invitation::device_id_valid(&s.device_id) {
                    return Err("invalid saved device identity".into());
                }
                Ok(s)
            }
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                Ok(State::default())
            }
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, state: &State) -> Result<()> {
        self.directory
            .write("state.json", &serde_json::to_vec(state)?)
    }
}
