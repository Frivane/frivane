//! Local same-CA leaf renewal, with supplied time and serial entropy.
//! No leaf private key, network access, clock, persistence or trust bypass.
use aegis_own_server_policy::certificate_time::{observe, Kind, State, DAY};
use rcgen::{
    CertificateParams, CustomExtension, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    SubjectPublicKeyInfo,
};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use std::io;
use x509_parser::{certificate::X509Certificate, parse_x509_certificate};

pub const NEW_LIFETIME_SECS: u64 = 90 * DAY;
pub const CA_SAFETY_SECS: u64 = DAY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Scheduled,
    RecoverExpired,
}

pub fn renew(
    ca_pem: &[u8],
    ca_key_pem: &str,
    leaf_pem: &[u8],
    now: u64,
    serial: [u8; 20],
    mode: Mode,
) -> io::Result<Option<Vec<u8>>> {
    let ca_der = single_der(ca_pem)?;
    let leaf_der = single_der(leaf_pem)?;
    let ca = parse(&ca_der)?;
    let leaf = parse(&leaf_der)?;
    let ca_params = CertificateParams::from_ca_cert_der(&ca_der).map_err(|_| refused())?;
    let mut params = CertificateParams::from_ca_cert_der(&leaf_der).map_err(|_| refused())?;
    validate_authority(&ca, &leaf, &ca_params, &params, now)?;
    let ca_key = KeyPair::from_pem(ca_key_pem).map_err(|_| refused())?;
    if ca_key.public_key_der() != ca.public_key().raw {
        return Err(refused());
    }
    let timing = observe(
        timestamp(params.not_before)?,
        timestamp(params.not_after)?,
        Kind::ServerLeaf,
        now,
    )
    .map_err(|_| refused())?;
    match mode {
        Mode::Scheduled if timing.state == State::Expired => return Err(refused()),
        Mode::Scheduled if !timing.renewal_due => return Ok(None),
        Mode::RecoverExpired if timing.state != State::Expired => return Err(refused()),
        _ => {}
    }
    if serial == [0; 20] || serial[0] > 0x7f || leaf.raw_serial() == serial.as_slice() {
        return Err(refused());
    }
    let end = now.checked_add(NEW_LIFETIME_SECS).ok_or_else(refused)?;
    if timestamp(ca_params.not_after)? < end.checked_add(CA_SAFETY_SECS).ok_or_else(refused)? {
        return Err(refused());
    }
    preserve_extensions(&mut params, &leaf)?;
    params.not_before =
        time::OffsetDateTime::from_unix_timestamp(i64::try_from(now).map_err(|_| refused())?)
            .map_err(|_| refused())?;
    params.not_after =
        time::OffsetDateTime::from_unix_timestamp(i64::try_from(end).map_err(|_| refused())?)
            .map_err(|_| refused())?;
    params.serial_number = Some(serial.to_vec().into());
    let public = SubjectPublicKeyInfo::from_der(leaf.public_key().raw).map_err(|_| refused())?;
    let issuer = ca_params.self_signed(&ca_key).map_err(|_| refused())?;
    let replacement = params
        .signed_by(&public, &issuer, &ca_key)
        .map_err(|_| refused())?;
    let checked = parse(replacement.der())?;
    checked
        .verify_signature(Some(ca.public_key()))
        .map_err(|_| refused())?;
    if checked.subject().as_raw() != leaf.subject().as_raw()
        || checked.issuer().as_raw() != leaf.issuer().as_raw()
        || checked.public_key().raw != leaf.public_key().raw
        || checked.extensions() != leaf.extensions()
    {
        return Err(refused());
    }
    Ok(Some(replacement.pem().into_bytes()))
}

fn validate_authority(
    ca: &X509Certificate<'_>,
    leaf: &X509Certificate<'_>,
    ca_params: &CertificateParams,
    leaf_params: &CertificateParams,
    now: u64,
) -> io::Result<()> {
    validate_ca_extensions(ca)?;
    let timing = observe(
        timestamp(ca_params.not_before)?,
        timestamp(ca_params.not_after)?,
        Kind::Ca,
        now,
    )
    .map_err(|_| refused())?;
    if matches!(timing.state, State::Expired | State::NotYetValid)
        || !matches!(ca_params.is_ca, IsCa::Ca(_))
        || !ca_params.key_usages.contains(&KeyUsagePurpose::KeyCertSign)
        || matches!(leaf_params.is_ca, IsCa::Ca(_))
        || leaf_params.extended_key_usages != [ExtendedKeyUsagePurpose::ServerAuth]
        || leaf_params.subject_alt_names.is_empty()
        || timestamp(leaf_params.not_before)? > now
        || leaf.issuer().as_raw() != ca.subject().as_raw()
        || ca.issuer().as_raw() != ca.subject().as_raw()
        || ca_params.name_constraints.is_some()
    {
        return Err(refused());
    }
    ca.verify_signature(None).map_err(|_| refused())?;
    // Only this local signer ignores OLD leaf expiry; no TLS verifier changes.
    leaf.verify_signature(Some(ca.public_key()))
        .map_err(|_| refused())
}

fn validate_ca_extensions(ca: &X509Certificate<'_>) -> io::Result<()> {
    let mut seen = std::collections::HashSet::new();
    for extension in ca.extensions() {
        let oid = extension.oid.to_id_string();
        if !matches!(
            oid.as_str(),
            "2.5.29.14" | "2.5.29.15" | "2.5.29.19" | "2.5.29.35"
        ) || !seen.insert(oid)
        {
            return Err(refused());
        }
    }
    Ok(())
}

fn preserve_extensions(
    params: &mut CertificateParams,
    leaf: &X509Certificate<'_>,
) -> io::Result<()> {
    params.subject_alt_names.clear();
    params.key_usages.clear();
    params.extended_key_usages.clear();
    params.is_ca = IsCa::NoCa;
    params.name_constraints = None;
    params.use_authority_key_identifier_extension = false;
    params.custom_extensions.clear();
    let mut seen = std::collections::HashSet::new();
    for ext in leaf.extensions() {
        let oid = ext.oid.to_id_string();
        if !seen.insert(oid.clone()) || seen.len() > 16 {
            return Err(refused());
        }
        let number = match oid.as_str() {
            "2.5.29.14" => 14,
            "2.5.29.15" => 15,
            "2.5.29.17" => 17,
            "2.5.29.19" => 19,
            "2.5.29.35" => 35,
            "2.5.29.37" => 37,
            // Unknown semantics (including CT/revocation policy) need explicit review.
            _ => return Err(refused()),
        };
        let mut copied = CustomExtension::from_oid_content(&[2, 5, 29, number], ext.value.to_vec());
        copied.set_criticality(ext.critical);
        params.custom_extensions.push(copied);
    }
    Ok(())
}

pub(crate) fn single_der(pem: &[u8]) -> io::Result<CertificateDer<'static>> {
    if pem.is_empty() || pem.len() > 65536 {
        return Err(refused());
    }
    let mut certs = CertificateDer::pem_slice_iter(pem);
    let der = certs.next().ok_or_else(refused)?.map_err(|_| refused())?;
    if certs.next().is_some() {
        return Err(refused());
    }
    Ok(der)
}

fn parse<'a>(der: &'a CertificateDer<'_>) -> io::Result<X509Certificate<'a>> {
    let (remaining, cert) = parse_x509_certificate(der).map_err(|_| refused())?;
    if !remaining.is_empty() {
        return Err(refused());
    }
    Ok(cert)
}

fn timestamp(value: time::OffsetDateTime) -> io::Result<u64> {
    u64::try_from(value.unix_timestamp()).map_err(|_| refused())
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "same-CA leaf renewal refused")
}

#[cfg(test)]
mod tests;
