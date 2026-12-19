//! A device joins a group by the owner's invitation.
//!
//! The invitation carries the owner's public record, the server list v2 the
//! owner signed, the CA certificates its pins name, and one slot: a
//! `device_id` and its one-time code. The device makes its key here and never
//! sends it anywhere; the server it reaches binds the key's SPKI to the slot
//! and passes the binding to its neighbors. The owner's program later puts
//! the key into the device list under the owner's signature.
//!
//! The directory left behind is the ordinary own-fleet state
//! (`own_fleet::install`) with a self-signed device certificate. The
//! `device-ca.pem` it needs is the group's format CA from the invitation: the
//! server list names it, nothing is issued by it.
use aegis_core::group_devices::{
    dial_neighbor, self_signed_identity, spki_sha256, verify_server_list, write_claim, ClaimReply,
    NeighborSettings, SLOT_CODE_LEN,
};
use aegis_core::own_fleet::Fleet;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

pub use aegis_core::group_devices::{GroupInvitation, INVITATION_SCHEMA as SCHEMA};

/// The device's key went into the slot on `server_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrolled {
    pub device_id: String,
    pub spki_sha256: String,
    pub server_id: String,
}

/// Check the invitation, make the key and the own-fleet state in `dir` (a
/// new private directory), then claim the slot on the first server of the
/// list that binds it.
pub async fn enroll(invitation: &GroupInvitation, dir: &Path, now: u64) -> Result<Enrolled> {
    ensure!(invitation.schema == SCHEMA, "unknown group invitation");
    let mut code = zeroize::Zeroizing::new([0u8; SLOT_CODE_LEN]);
    hex::decode_to_slice(invitation.code.as_bytes(), code.as_mut())
        .context("group invitation code")?;
    let (group, owner, _) = invitation
        .owner
        .public()
        .map_err(|_| anyhow::anyhow!("group invitation owner record"))?;
    let list = invitation.server_list.as_bytes();
    let fleet = verify_server_list(list, &group, &owner, now, None)
        .context("group server list is not the owner's")?;
    let device_ca_pin = fleet
        .servers()
        .first()
        .map(|server| server.device_ca_sha256.clone())
        .context("empty group server list")?;
    ensure!(
        crate::own_fleet::ca_digest(invitation.device_ca_pem.as_bytes())? == device_ca_pin,
        "group format CA differs from the server list"
    );
    private_dir(dir)?;
    let write = |name: &str, bytes: &[u8]| {
        aegis_core::secret_file::write_private_new(&dir.join(name), bytes)
            .with_context(|| format!("write {name}"))
    };
    write(".lock", b"")?;
    let profile = hex::encode(Sha256::digest(list));
    write("bundle-profile.sha256", profile.as_bytes())?;
    write("device-ca.pem", invitation.device_ca_pem.as_bytes())?;
    let pins: Vec<&str> = fleet
        .servers()
        .iter()
        .flat_map(|s| [s.outer_ca_sha256.as_str(), s.inner_ca_sha256.as_str()])
        .collect();
    for pem in &invitation.ca_pems {
        let pin = crate::own_fleet::ca_digest(pem.as_bytes())?;
        ensure!(
            pins.contains(&pin.as_str()),
            "invitation CA not in the server list"
        );
        if !dir.join(format!("fleet-ca-{pin}.pem")).exists() {
            write(&format!("fleet-ca-{pin}.pem"), pem.as_bytes())?;
        }
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = self_signed_identity(&key, &invitation.device_id)
        .map_err(|_| anyhow::anyhow!("device certificate"))?;
    write("device.key", key.serialize_pem().as_bytes())?;
    write("device.pem", pem_certificate(cert.as_ref()).as_bytes())?;
    let spki =
        hex::encode(spki_sha256(&cert).map_err(|_| anyhow::anyhow!("device certificate key"))?);
    crate::own_fleet::install(
        dir,
        crate::own_fleet::Binding {
            version: 2,
            profile_sha256: profile,
            fleet_id: group.as_str().to_owned(),
            signing_key: hex::encode(owner.ed25519),
            mldsa65_key: Some(hex::encode(owner.mldsa65.as_slice())),
            device_ca_sha256: device_ca_pin,
        },
        list,
        now,
    )?;
    let server_id = claim(&fleet, dir, &invitation.device_id, &code, &key, cert, now).await?;
    Ok(Enrolled {
        device_id: invitation.device_id.clone(),
        spki_sha256: spki,
        server_id,
    })
}

async fn claim(
    fleet: &Fleet,
    dir: &Path,
    device_id: &str,
    code: &[u8; SLOT_CODE_LEN],
    key: &rcgen::KeyPair,
    cert: rustls::pki_types::CertificateDer<'static>,
    now: u64,
) -> Result<String> {
    let plan = fleet.connection_plan(now)?;
    for server in &plan {
        let node = NeighborSettings {
            id: server.id.clone(),
            address: server.relay.to_string(),
            outer_server_name: server.outer_server_name.clone(),
            outer_ca: dir.join(format!("fleet-ca-{}.pem", server.outer_ca_sha256)),
            inner_server_name: server.inner_server_name.clone(),
            inner_ca: dir.join(format!("fleet-ca-{}.pem", server.inner_ca_sha256)),
        };
        let roots = aegis_core::secure_channel::load_trust_roots(&node.inner_ca)?;
        let mut inner =
            rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::inner())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![cert.clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )?;
        inner.resumption = rustls::client::Resumption::disabled();
        let attempt = async {
            let mut stream = dial_neighbor(&node, Arc::new(inner)).await?;
            write_claim(&mut stream, device_id, code).await
        };
        match attempt.await {
            Ok(ClaimReply::Bound) => return Ok(server.id.clone()),
            Ok(ClaimReply::NotBound) => {
                tracing::warn!(server = %server.id, "group slot not bound here");
            }
            Err(error) => {
                tracing::warn!(server = %server.id, %error, "group slot claim failed");
            }
        }
    }
    bail!("no group server bound the slot")
}

fn private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    ensure!(
        std::fs::read_dir(dir)?.next().is_none(),
        "group enrollment needs an empty directory"
    );
    Ok(())
}

fn pem_certificate(der: &[u8]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in text.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}
