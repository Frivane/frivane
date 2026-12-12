//! What the phone can say about an invitation before it uses it.
//!
//! A link opened from another app or a web page is only a request. The user
//! sees which server it leads to and decides. This module reads the package
//! and names the server; it writes nothing, opens no connection and returns
//! neither the invitation token nor the device id.

use crate::android_screen::{admit_import, public_name};
use crate::device_invite::InvitePackage;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The code of a preview that waits for the user's answer.
pub const CONFIRM: &str = "invite_confirm";

/// `bundle.json` and `inner-ca.pem` in `InvitePackage::public_files`.
const PROFILE: usize = 0;
const INNER_CA: usize = 2;

#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
    /// The relay's public name. Empty when the profile has an address there:
    /// the app does not show addresses.
    pub server: String,
    /// SHA-256 of the CA that every answer of this server must be signed by.
    /// Own servers share one public name, so this is what tells them apart.
    pub fingerprint: String,
}

impl Preview {
    pub fn json(&self) -> String {
        json!({
            "code": CONFIRM,
            "server": self.server,
            "fingerprint": self.fingerprint,
        })
        .to_string()
    }
}

/// Only a link is accepted here: the caller has text from an intent.
pub fn preview(link: &[u8]) -> Result<Preview, &'static str> {
    let admitted = Zeroizing::new(admit_import(link, true)?);
    let package = InvitePackage::parse(&admitted)?;
    let public = package.public_files();
    let profile: Value =
        serde_json::from_slice(&public[PROFILE]).map_err(|_| "invite_bundle_invalid")?;
    let server = profile
        .get("outer_server_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    Ok(Preview {
        server: public_name(server),
        fingerprint: fingerprint(&public[INNER_CA])?,
    })
}

/// Covers every certificate in the file: a second CA behind a known one must
/// change what the user sees. One certificate gives its ordinary fingerprint.
fn fingerprint(pem: &[u8]) -> Result<String, &'static str> {
    let mut hash = Sha256::new();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        hash.update(certificate.map_err(|_| "invite_bundle_invalid")?.as_ref());
    }
    let hex = hex::encode_upper(hash.finalize());
    let groups: Vec<&str> = (0..hex.len())
        .step_by(4)
        .map(|at| &hex[at..at + 4])
        .collect();
    Ok(groups.join(" "))
}

#[cfg(test)]
#[path = "android_invite_preview_tests.rs"]
mod tests;
