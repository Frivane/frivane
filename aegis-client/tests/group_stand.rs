//! Lab stand of the server group (stage 3): three real `aegis-server`
//! processes on loopback, group mode, one owner. Not the fleet, nothing is
//! installed. The device side is the shared fleet cycle
//! (`own_fleet::opener::open`) with the client's own foreign-server rule and
//! the ordinary carrier (outer TLS, h2, inner TLS with a self-signed key).
//!
//! Run: `AEGIS_SERVER_BIN=<path> cargo test -p aegis-client --test group_stand -- --ignored`.
#![cfg(unix)]

use aegis_client::device_certificate_status::{device_refusal, DeviceRefusal};
use aegis_client::foreign_server::is_foreign_server;
use aegis_core::group_devices::{
    dial_neighbor, plan, self_signed_identity, sign, spki_sha256, DeviceEntry, DeviceList,
    InstallPlan, NeighborSettings, Role, ServerFacts,
};
use aegis_core::own_fleet::opener::{
    open, AttemptEvidence, AttemptFailure, OpenError, ServerOpener,
};
use aegis_core::own_fleet::{Failure, Fleet, Manifest, Server, ServerRole, SignedManifest, Trust};
use aegis_core::owner_center::{
    BackupPassword, CenterDraft, GroupId, GroupPolicy, OwnerCenter, OwnerKeyStore, PrivateFileStore,
};
use aegis_core::secure_channel::{self, OpenRequest, Transport};
use anyhow::{ensure, Context, Result};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

const IDS: [&str; 3] = ["relay-a", "relay-b", "relay-c"];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Default)]
struct MemoryStore(Mutex<HashMap<String, Vec<u8>>>);

impl OwnerKeyStore for MemoryStore {
    fn load(
        &self,
        group: &GroupId,
    ) -> aegis_core::owner_center::Result<Option<Zeroizing<Vec<u8>>>> {
        let stored = self.0.lock().unwrap().get(group.as_str()).cloned();
        Ok(stored.map(Zeroizing::new))
    }
    fn insert_new(&self, group: &GroupId, secret: &[u8]) -> aegis_core::owner_center::Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert(group.as_str().into(), secret.to_vec());
        Ok(())
    }
}

/// A device key: self-signed P-256, as a group device holds it.
struct Device {
    key: KeyPair,
    cert: CertificateDer<'static>,
}

impl Device {
    fn new(id: &str) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = self_signed_identity(&key, id).unwrap();
        Self { key, cert }
    }
    fn spki(&self) -> String {
        hex::encode(spki_sha256(&self.cert).unwrap())
    }
}

struct Node {
    id: String,
    dir: PathBuf,
    address: SocketAddr,
    outer_der: CertificateDer<'static>,
    inner_ca_der: CertificateDer<'static>,
    facts: ServerFacts,
    child: Option<Child>,
}

impl Node {
    /// Install from scratch: the real `aegis-server installer-group prepare`
    /// in an empty directory, as the owner's installer runs it over SSH.
    fn install(base: &Path, id: &str, owner_record: &Path) -> Result<Self> {
        let binary = std::env::var("AEGIS_SERVER_BIN").context("AEGIS_SERVER_BIN")?;
        let dir = base.join(id);
        let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = reservation.local_addr()?;
        drop(reservation);
        let output = std::process::Command::new(binary)
            .args(["installer-group", "prepare", "--directory"])
            .arg(&dir)
            .args(["--server-id", id, "--listen", &address.to_string()])
            .args(["--outer-name", &format!("{id}.outer.test")])
            .args(["--inner-name", &format!("{id}.test")])
            .arg("--owner-record")
            .arg(owner_record)
            .env("AEGIS_NO_BANNER", "1")
            .output()?;
        ensure!(
            output.status.success(),
            "installer-group prepare {id}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let facts: ServerFacts = serde_json::from_slice(&output.stdout)?;
        ensure!(
            !dir.join("outer-ca.key").exists() && !dir.join("inner-ca.key").exists(),
            "a CA key stayed on the server"
        );
        let der = |pem: &str| -> Result<CertificateDer<'static>> {
            Ok(CertificateDer::from_pem_slice(pem.as_bytes())?)
        };
        Ok(Self {
            id: id.into(),
            dir,
            address: facts.address,
            outer_der: der(&facts.outer_ca_pem)?,
            inner_ca_der: der(&facts.inner_ca_pem)?,
            facts,
            child: None,
        })
    }

    fn neighbor(&self) -> NeighborSettings {
        NeighborSettings {
            id: self.id.clone(),
            address: self.address.to_string(),
            outer_server_name: format!("{}.outer.test", self.id),
            outer_ca: self.dir.join("outer-ca.pem"),
            inner_server_name: format!("{}.test", self.id),
            inner_ca: self.dir.join("inner-ca.pem"),
        }
    }

    /// The installer's configuration with the stand's knobs: loopback
    /// targets, fast exchange, and the per-address limit only when asked
    /// (every stand client comes from 127.0.0.1).
    fn configure(&self, rate_limit: bool) -> Result<()> {
        let path = self.dir.join("server.toml");
        let mut doc: toml::Table = std::fs::read_to_string(&path)?.parse()?;
        let table = |doc: &mut toml::Table, key: &str| -> Result<toml::Table> {
            Ok(doc
                .remove(key)
                .unwrap_or_else(|| toml::Value::Table(Default::default()))
                .try_into()?)
        };
        let mut policy = table(&mut doc, "target_policy")?;
        policy.insert("allow_local_network".into(), true.into());
        doc.insert("target_policy".into(), policy.into());
        let mut limit = table(&mut doc, "rate_limit")?;
        limit.insert("enabled".into(), rate_limit.into());
        limit.insert("max_auth_failures_per_ip".into(), 3.into());
        limit.insert("ban_duration_secs".into(), 300.into());
        doc.insert("rate_limit".into(), limit.into());
        let mut limits = table(&mut doc, "limits")?;
        limits.insert("shutdown_grace_ms".into(), 200.into());
        doc.insert("limits".into(), limits.into());
        let mut transport = table(&mut doc, "transport")?;
        let mut inner = table(&mut transport, "inner_tls")?;
        inner.insert("handshake_timeout_ms".into(), 4000.into());
        transport.insert("inner_tls".into(), inner.into());
        let mut group = table(&mut transport, "inner_tls_group")?;
        group.insert("sync_interval_secs".into(), 5.into());
        group.insert("startup_sync_secs".into(), 10.into());
        transport.insert("inner_tls_group".into(), group.into());
        doc.insert("transport".into(), transport.into());
        std::fs::write(&path, toml::to_string(&doc)?)?;
        Ok(())
    }

    /// What the installer does over SSH after the owner signed: CA files
    /// first (the list names them), then both lists into `incoming`.
    fn distribute(&self, plan: &InstallPlan) -> Result<()> {
        for (name, pem) in &plan.ca_files {
            let path = self.dir.join("state/ca").join(name);
            if !path.exists() {
                private_file(&path, pem.as_bytes())?;
            }
        }
        self.publish_servers(&plan.server_list)?;
        self.publish(&plan.device_list)
    }

    async fn start(&mut self) -> Result<()> {
        let binary = std::env::var("AEGIS_SERVER_BIN").context("AEGIS_SERVER_BIN")?;
        let log = std::fs::File::create(self.dir.join("server.log"))?;
        let out = log.try_clone()?;
        self.child = Some(
            Command::new(binary)
                .arg("--config")
                .arg(self.dir.join("server.toml"))
                .current_dir(&self.dir)
                .env("AEGIS_NO_BANNER", "1")
                .env("RUST_LOG", "info")
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(log)
                .kill_on_drop(true)
                .spawn()?,
        );
        tokio::time::timeout(Duration::from_secs(35), async {
            loop {
                ensure!(
                    self.child.as_mut().unwrap().try_wait()?.is_none(),
                    "{} exited before ready",
                    self.id
                );
                if TcpStream::connect(self.address).await.is_ok() {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .context("startup bound")?
    }

    async fn stop(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            child.start_kill()?;
            tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
        }
        Ok(())
    }

    /// The owner program's delivery: one file into `incoming/`.
    fn publish(&self, signed: &[u8]) -> Result<()> {
        self.publish_as("device-list.json", signed)
    }
    fn publish_servers(&self, signed: &[u8]) -> Result<()> {
        self.publish_as("server-list.json", signed)
    }
    fn publish_as(&self, name: &str, signed: &[u8]) -> Result<()> {
        let staged = self.dir.join("state/.incoming.tmp");
        private_file(&staged, signed)?;
        std::fs::rename(&staged, self.dir.join("state/incoming").join(name))?;
        Ok(())
    }

    fn floor(&self) -> Result<u64> {
        Ok(
            std::fs::read_to_string(self.dir.join("state/device-list.floor"))?
                .trim()
                .parse()?,
        )
    }
}

fn owner_center() -> Result<OwnerCenter> {
    let draft = CenterDraft::generate(GroupPolicy::default())?;
    let password = BackupPassword::new("group-stand-backup-2026".into())?;
    let proof = draft.verify_backup(&draft.seal_backup(&password)?, &password)?;
    Ok(draft.commit(&MemoryStore::default(), proof)?)
}

/// The signed server list the device holds (fleet manifest v1).
fn fleet(nodes: &[Node], device_ca: &rcgen::Certificate) -> Result<Fleet> {
    let signer_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let trust = Trust {
        fleet_id: sha256_hex(b"group-stand"),
        signing_key: signer_key.public_key_raw().try_into()?,
        mldsa65_key: None,
        device_ca_sha256: sha256_hex(device_ca.der()),
    };
    let manifest = Manifest {
        schema: aegis_core::own_fleet::SCHEMA.into(),
        fleet_id: trust.fleet_id.clone(),
        revision: 1,
        issued_at_unix_secs: now() - 60,
        expires_at_unix_secs: now() + 3_600,
        home_exits: Vec::new(),
        servers: nodes
            .iter()
            .map(|node| Server {
                id: node.id.clone(),
                relay: node.address,
                enrollment: node.address,
                outer_server_name: format!("{}.outer.test", node.id),
                inner_server_name: format!("{}.test", node.id),
                enrollment_server_name: "enroll.test".into(),
                outer_ca_sha256: sha256_hex(&node.outer_der),
                inner_ca_sha256: sha256_hex(&node.inner_ca_der),
                device_ca_sha256: trust.device_ca_sha256.clone(),
                role: ServerRole::Direct,
                exit_country: None,
            })
            .collect(),
    };
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            signer_key.serialize_der(),
        )))?
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .context("ed25519")?;
    let signature = hex::encode(signer.sign(&manifest.signing_bytes()?)?);
    let bytes = serde_json::to_vec(&SignedManifest {
        manifest,
        signature,
    })?;
    Ok(trust.verify(&bytes, now(), None)?)
}

#[path = "group_stand/carrier.rs"]
mod carrier;
#[path = "group_stand/clean.rs"]
mod clean;
#[path = "group_stand/guests.rs"]
mod guests;
#[path = "group_stand/invite.rs"]
mod invite;
#[path = "group_stand/probe.rs"]
mod probe;
#[path = "group_stand/quic.rs"]
mod quic;
#[path = "group_stand/scenario.rs"]
mod scenario;
