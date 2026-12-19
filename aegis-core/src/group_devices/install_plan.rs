//! Программа владельца при установке группы: из открытых сведений серверов
//! собрать список серверов v2, первую ревизию списка устройств, файлы центров
//! и приглашения для первых устройств. Ключ владельца нужен только здесь, на
//! его машине; на серверы уходят подписанные списки и открытые центры.
use super::invitation::{GroupInvitation, INVITATION_SCHEMA};
use super::list::{slot_code_sha256, DeviceEntry, DeviceList, Role, SlotEntry};
use super::{sign, sign_server_list, Error, Result};
use crate::own_fleet::{Manifest, Server, ServerRole, MAX_LIFETIME_SECS, SCHEMA_V2};
use crate::owner_center::OwnerCenter;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

/// Срок мест для первых устройств.
pub const FIRST_SLOT_SECS: u64 = 7 * crate::owner_center::DAY_SECS;

/// Что печатает `aegis-server installer-group prepare`: только открытое.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFacts {
    pub server_id: String,
    /// Адрес для устройств и соседей (`relay` в списке серверов).
    pub address: SocketAddr,
    pub outer_server_name: String,
    pub inner_server_name: String,
    pub outer_ca_pem: String,
    pub inner_ca_pem: String,
    /// SHA-256 SPKI ключа сервера для обмена с соседями (запись `server`).
    pub server_spki_sha256: String,
}

/// Итог: что раздать серверам и что отдать устройствам.
pub struct InstallPlan {
    pub server_list: Vec<u8>,
    pub device_list: Vec<u8>,
    /// The signed device list's content, for the owner's later revisions.
    pub list: DeviceList,
    /// `(имя файла в ca_dir, PEM)` для каждого центра списка.
    pub ca_files: Vec<(String, String)>,
    pub invitations: Vec<GroupInvitation>,
}

pub(super) fn ca_digest(pem: &str) -> Result<String> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::Format)?;
    let [cert] = certs.as_slice() else {
        return Err(Error::Format);
    };
    Ok(hex::encode(Sha256::digest(cert.as_ref())))
}

/// Центр устройств группы: открытый сертификат для формата `own_fleet`.
/// Закрытый ключ выбрасывается, выпустить им ничего нельзя.
fn format_ca() -> Result<String> {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_| Error::Format)?;
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|_| Error::Format)?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    Ok(params.self_signed(&key).map_err(|_| Error::Format)?.pem())
}

/// Ревизия `revision` обоих списков для серверов `facts` и места `slots`.
pub fn plan(
    center: &OwnerCenter,
    facts: &[ServerFacts],
    slots: &[&str],
    revision: u64,
    now: u64,
) -> Result<InstallPlan> {
    if facts.is_empty() {
        return Err(Error::Group);
    }
    let device_ca_pem = format_ca()?;
    let device_ca = ca_digest(&device_ca_pem)?;
    let mut ca_files = Vec::new();
    let mut servers = Vec::new();
    for fact in facts {
        let outer = ca_digest(&fact.outer_ca_pem)?;
        let inner = ca_digest(&fact.inner_ca_pem)?;
        for (pin, pem) in [(&outer, &fact.outer_ca_pem), (&inner, &fact.inner_ca_pem)] {
            let name = format!("fleet-ca-{pin}.pem");
            if !ca_files.iter().any(|(n, _)| n == &name) {
                ca_files.push((name, pem.clone()));
            }
        }
        // У группового сервера нет службы выдачи: поля выдачи повторяют relay.
        servers.push(Server {
            id: fact.server_id.clone(),
            relay: fact.address,
            enrollment: fact.address,
            outer_server_name: fact.outer_server_name.clone(),
            inner_server_name: fact.inner_server_name.clone(),
            enrollment_server_name: fact.outer_server_name.clone(),
            outer_ca_sha256: outer,
            inner_ca_sha256: inner,
            device_ca_sha256: device_ca.clone(),
            role: ServerRole::Direct,
            exit_country: None,
        });
    }
    let manifest = Manifest {
        schema: SCHEMA_V2.into(),
        fleet_id: center.group_id().as_str().into(),
        revision,
        issued_at_unix_secs: now,
        expires_at_unix_secs: now + MAX_LIFETIME_SECS,
        home_exits: Vec::new(),
        servers,
    };
    let server_list = sign_server_list(center, manifest)?;
    let mut list = DeviceList::draft(center.group_id(), revision, now, center.policy());
    for fact in facts {
        list.devices.push(DeviceEntry {
            device_id: fact.server_id.clone(),
            spki_sha256: fact.server_spki_sha256.clone(),
            role: Role::Server,
            revoked: false,
        });
    }
    let record = center.record().map_err(|_| Error::Format)?;
    let server_list_text = String::from_utf8(server_list.clone()).map_err(|_| Error::Format)?;
    let ca_pems: Vec<String> = ca_files.iter().map(|(_, pem)| pem.clone()).collect();
    let mut invitations = Vec::new();
    for device_id in slots {
        let code = zeroize::Zeroizing::new(rand::random::<[u8; 32]>());
        list.slots.push(SlotEntry {
            device_id: (*device_id).into(),
            code_sha256: hex::encode(slot_code_sha256(code.as_slice())),
            expires_at: (now + FIRST_SLOT_SECS).min(list.expires_at),
        });
        invitations.push(GroupInvitation {
            schema: INVITATION_SCHEMA.into(),
            owner: record.clone(),
            server_list: server_list_text.clone(),
            ca_pems: ca_pems.clone(),
            device_ca_pem: device_ca_pem.clone(),
            device_id: (*device_id).into(),
            code: hex::encode(code.as_slice()).into(),
        });
    }
    let device_list = sign(center, &list)?;
    Ok(InstallPlan {
        server_list,
        device_list,
        list,
        ca_files,
        invitations,
    })
}
