//! Installed fleet state, bound to an already admitted device profile.
mod state;
mod template;
pub use state::{Binding, State};
pub use template::validate_template;
#[cfg(unix)]
pub mod android;
#[cfg(unix)]
pub mod android_import;
#[cfg(all(test, unix))]
mod android_tests;
pub mod held;
#[cfg(test)]
mod held_tests;
#[cfg(unix)]
mod store;

use anyhow::{ensure, Result};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use sha2::{Digest, Sha256};

pub fn ca_digest(pem: &[u8]) -> Result<String> {
    let certs = CertificateDer::pem_slice_iter(pem).collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        certs.len() == 1,
        "fleet requires one exact CA certificate per pin"
    );
    aegis_core::secure_channel::enrollment::validate_device_ca(pem)?;
    Ok(hex::encode(Sha256::digest(certs[0].as_ref())))
}

#[cfg(unix)]
pub use store::{install, mutate, read, FILE};
#[cfg(unix)]
mod runtime;
#[cfg(unix)]
pub use runtime::{load, project, remember, remember_async, update, update_async};

#[cfg(unix)]
pub mod cli;
#[cfg(unix)]
mod envelope_input;
#[cfg(unix)]
mod fallback;
#[cfg(unix)]
pub use fallback::import_envelope;

#[cfg(test)]
mod envelope_tests;

#[cfg(all(test, unix))]
mod envelope_store_tests;
