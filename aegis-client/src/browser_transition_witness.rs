//! Public signed intent inspection, never an apply/renewal/runtime witness.
use aegis_core::secure_channel::ca_transition::ProfileTransition;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub ca_pem: String,
    pub statement: ProfileTransition,
    pub observed_unix_secs: u64,
    pub predecessor_bundle_sha256: String,
    pub successor_bundle_sha256: String,
    pub successor_browser_profile_id: String,
}

#[derive(Debug, Serialize)]
pub struct Witness {
    pub schema: &'static str,
    pub signature_valid: bool,
    pub target_in_release_catalog: bool,
    pub runtime_backends_available: bool,
    pub applied: bool,
    pub qualified: bool,
}

pub fn inspect(request: &Request) -> Result<Witness, &'static str> {
    let statement = &request.statement;
    if request.ca_pem.len() > 64 * 1024
        || statement.version != 2
        || statement.predecessor_profile_sha256 != request.predecessor_bundle_sha256
        || statement.successor_profile_sha256 != request.successor_bundle_sha256
        || statement.successor_browser_profile_id.as_deref()
            != Some(request.successor_browser_profile_id.as_str())
    {
        return Err("browser transition witness rejected");
    }
    statement
        .verify(request.ca_pem.as_bytes(), request.observed_unix_secs)
        .map_err(|_| "browser transition witness rejected")?;
    Ok(Witness {
        schema: "aegis_browser_transition_intent_v1",
        signature_valid: true,
        target_in_release_catalog: aegis_chrome_profile::BrowserProfileId::parse(
            &request.successor_browser_profile_id,
        )
        .is_some(),
        runtime_backends_available: cfg!(all(
            target_os = "linux",
            feature = "chrome-like-tls",
            feature = "chrome-like-quic"
        )),
        applied: false,
        qualified: false,
    })
}

/// Stdin contains only public CA/statement/expected bindings. No config,
/// identity directory, private key, network, state mutation or wall-clock IO.
#[cfg(target_os = "linux")]
pub fn run_cli() -> std::process::ExitCode {
    use std::io::{Read, Write};
    // Only fixed reason strings leave this public parser. Never echo input,
    // serde errors, CA/statement material or an OS error description.
    let result = (|| -> Result<(), &'static str> {
        let mut raw = Vec::new();
        std::io::stdin()
            .lock()
            .take(128 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "browser transition witness input read rejected")?;
        if raw.is_empty() {
            return Err("browser transition witness empty input rejected");
        }
        if raw.len() > 128 * 1024 {
            return Err("browser transition witness input too large");
        }
        let request: Request =
            serde_json::from_slice(&raw).map_err(|_| "browser transition witness json rejected")?;
        let witness =
            inspect(&request).map_err(|_| "browser transition witness intent rejected")?;
        let mut output = serde_json::to_vec(&witness)
            .map_err(|_| "browser transition witness output rejected")?;
        output.push(b'\n');
        std::io::stdout()
            .lock()
            .write_all(&output)
            .map_err(|_| "browser transition witness output rejected")
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{reason}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

    const NOW: u64 = 1_700_000_000;

    fn request(id: &str) -> Request {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_pem = params.self_signed(&key).unwrap().pem();
        let predecessor = "ab".repeat(32);
        let successor = "cd".repeat(32);
        let statement = ProfileTransition::sign_with_browser_id(
            ca_pem.as_bytes(),
            key.serialize_pem().as_bytes(),
            &predecessor,
            &successor,
            id,
            NOW,
            NOW + 600,
            NOW + 1,
        )
        .unwrap();
        Request {
            ca_pem,
            statement,
            observed_unix_secs: NOW + 1,
            predecessor_bundle_sha256: predecessor,
            successor_bundle_sha256: successor,
            successor_browser_profile_id: id.into(),
        }
    }

    #[test]
    fn signature_is_not_catalog_qualification_or_application() {
        let unknown = inspect(&request("chrome-158-test-only")).unwrap();
        assert!(unknown.signature_valid);
        assert!(!unknown.target_in_release_catalog);
        assert!(!unknown.applied);
        assert!(!unknown.qualified);
        let known = inspect(&request(aegis_chrome_profile::active_browser_profile_id())).unwrap();
        assert!(known.target_in_release_catalog);
        assert!(!known.applied);
        assert_eq!(
            known.runtime_backends_available,
            cfg!(all(
                target_os = "linux",
                feature = "chrome-like-tls",
                feature = "chrome-like-quic"
            ))
        );
    }

    #[test]
    fn signature_window_ca_and_exact_target_cannot_be_bypassed() {
        let mut r = request(aegis_chrome_profile::active_browser_profile_id());
        r.statement.signature.clear();
        assert!(inspect(&r).is_err());
        let mut r = request("chrome-158-test-only");
        r.observed_unix_secs = NOW + 600;
        assert!(inspect(&r).is_err());
        let mut r = request("chrome-158-test-only");
        r.observed_unix_secs = NOW - 1;
        assert!(inspect(&r).is_err());
        let mut r = request("chrome-158-test-only");
        r.statement.version = 1;
        r.statement.successor_browser_profile_id = None;
        assert!(inspect(&r).is_err());
        let mut r = request("chrome-158-test-only");
        r.successor_browser_profile_id = "chrome-157-test-only".into();
        assert!(inspect(&r).is_err());
        let mut r = request("chrome-158-test-only");
        r.predecessor_bundle_sha256 = "ef".repeat(32);
        assert!(inspect(&r).is_err());
        let mut r = request("chrome-158-test-only");
        r.successor_bundle_sha256 = "ef".repeat(32);
        assert!(inspect(&r).is_err());
        let mut r = request("chrome-158-test-only");
        r.ca_pem.push('\n');
        assert!(inspect(&r).is_err());
    }
}
