//! One post-handshake gate, shared by data and enrollment TLS.
use super::kx_floor_paths::FloorPaths;
use rustls::{CommonState, NamedGroup};
use std::io;

#[cfg(feature = "device-enrollment")]
use super::kx_floor::rejected;
#[cfg(feature = "device-enrollment")]
use std::{path::PathBuf, sync::Arc};

#[derive(Clone, Default)]
pub struct Gate {
    #[cfg(feature = "device-enrollment")]
    ca: Arc<[u8]>,
    #[cfg(feature = "device-enrollment")]
    paths: Option<FloorPaths>,
}

impl Gate {
    pub fn pinned(ca: &[u8]) -> Self {
        #[cfg(not(feature = "device-enrollment"))]
        {
            let _ = ca;
            Self::default()
        }
        #[cfg(feature = "device-enrollment")]
        Self {
            ca: ca.into(),
            ..Self::default()
        }
    }

    #[cfg(feature = "device-enrollment")]
    pub fn with_path(mut self, path: PathBuf) -> Self {
        self.paths = Some(FloorPaths {
            state: super::kx_floor::store::state_path(&path),
            document: path,
        });
        self
    }

    pub fn configured(ca: &[u8], paths: Option<&FloorPaths>) -> io::Result<Self> {
        let mut gate = Self::pinned(ca);
        if let Some(paths) = paths {
            paths.validate()?;
            #[cfg(feature = "device-enrollment")]
            {
                gate.paths = Some(paths.clone());
            }
            #[cfg(not(feature = "device-enrollment"))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "floor requires device-enrollment",
            ));
        }
        let _ = &mut gate;
        Ok(gate)
    }

    #[cfg(feature = "device-enrollment")]
    pub fn with_paths(mut self, paths: FloorPaths) -> Self {
        self.paths = Some(paths);
        self
    }

    #[cfg(feature = "device-enrollment")]
    pub(crate) fn delivery(&self) -> io::Result<Vec<u8>> {
        let paths = self.paths.as_ref().ok_or_else(rejected)?;
        let now = super::registry::unix_now()?;
        super::kx_floor_delivery::read_stored(paths, &self.ca, now)
    }

    pub fn check(&self, connection: &CommonState) -> io::Result<()> {
        let minimum = self.minimum()?;
        match (
            minimum,
            connection.negotiated_key_exchange_group().map(|g| g.name()),
        ) {
            (_, Some(NamedGroup::X25519MLKEM768)) | (0, Some(NamedGroup::X25519)) => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "inner key exchange group rejected",
            )),
        }
    }

    fn minimum(&self) -> io::Result<u8> {
        #[cfg(feature = "device-enrollment")]
        if let Some(paths) = &self.paths {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| rejected())?
                .as_secs();
            return super::kx_floor::store::minimum_at(paths, &self.ca, now);
        }
        Ok(0)
    }
}
