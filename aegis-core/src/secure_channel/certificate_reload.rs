//! Cached public-chain replacement; handshake resolution never reads files.
use aegis_own_server_policy::certificate_time::{observe, Kind, State, DAY};
use rustls::pki_types::pem::PemObject;
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    io,
    sync::{Arc, RwLock},
};

#[derive(Debug)]
pub struct ReloadingCertificate {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ReloadingCertificate {
    pub fn new(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        provider: &CryptoProvider,
    ) -> io::Result<Arc<Self>> {
        let key = CertifiedKey::from_der(certs, key, provider).map_err(|_| refused())?;
        key.keys_match().map_err(|_| refused())?;
        Ok(Arc::new(Self {
            current: RwLock::new(Arc::new(key)),
        }))
    }

    pub fn replace(&self, pem: &[u8], now: u64) -> io::Result<bool> {
        if pem.is_empty() || pem.len() > 65536 {
            return Err(refused());
        }
        let certs = CertificateDer::pem_slice_iter(pem)
            .take(9)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| refused())?;
        let old = self.current.read().map_err(|_| refused())?.clone();
        if certs == old.cert {
            return Ok(false);
        }
        validate_replacement(&old.cert, &certs, now)?;
        let next = CertifiedKey::new(certs, old.key.clone());
        next.keys_match().map_err(|_| refused())?;
        let mut current = self.current.write().map_err(|_| refused())?;
        if !Arc::ptr_eq(&old, &current) {
            return Err(refused());
        }
        *current = Arc::new(next);
        Ok(true)
    }

    /// Poll public data on a dedicated OS thread; no runtime worker/handshake IO.
    /// A bad replacement leaves the last good chain active. No verifier, registry,
    /// ticket or session policy is changed. This is not certificate authorization:
    /// peers still validate the CA signature; the publisher owns trusted file IO.
    pub fn watch(self: &Arc<Self>, path: std::path::PathBuf) -> io::Result<()> {
        let weak = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("public-cert-reload".into())
            .spawn(move || {
                let mut failing = false;
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(30));
                    let Some(resolver) = weak.upgrade() else {
                        return;
                    };
                    let result = crate::secret_file::read_config(&path, 65536)
                        .and_then(|pem| resolver.replace(&pem, super::registry::unix_now()?));
                    if result.is_err() && !failing {
                        tracing::warn!("public certificate reload refused; retaining cached chain");
                    }
                    failing = result.is_err();
                }
            })
            .map(|_| ())
    }
}

fn validate_replacement(
    old: &[CertificateDer<'_>],
    next: &[CertificateDer<'_>],
    now: u64,
) -> io::Result<()> {
    if old.is_empty() || old.len() != next.len() || next.len() > 8 || old[1..] != next[1..] {
        return Err(refused());
    }
    let (rest, old) = x509_parser::parse_x509_certificate(&old[0]).map_err(|_| refused())?;
    if !rest.is_empty() {
        return Err(refused());
    }
    let (rest, next) = x509_parser::parse_x509_certificate(&next[0]).map_err(|_| refused())?;
    if !rest.is_empty()
        || next.public_key().raw != old.public_key().raw
        || next.subject().as_raw() != old.subject().as_raw()
        || next.issuer().as_raw() != old.issuer().as_raw()
        || next.extensions() != old.extensions()
        || next.validity().not_before <= old.validity().not_before
        || next.raw_serial() == old.raw_serial()
    {
        return Err(refused());
    }
    let start = u64::try_from(next.validity().not_before.timestamp()).map_err(|_| refused())?;
    let end = u64::try_from(next.validity().not_after.timestamp()).map_err(|_| refused())?;
    let observation = observe(start, end, Kind::ServerLeaf, now).map_err(|_| refused())?;
    if !matches!(
        observation.state,
        State::Valid | State::Expiring | State::Critical
    ) || !(90 * DAY..=200 * DAY).contains(&(end - start))
    {
        return Err(refused());
    }
    Ok(())
}

impl ResolvesServerCert for ReloadingCertificate {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|value| Arc::clone(&value))
    }
}

fn refused() -> io::Error {
    io::Error::other("public certificate reload refused")
}

#[cfg(test)]
mod tests;
