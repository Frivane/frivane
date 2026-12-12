use super::*;

impl Client {
    /// Inner TLS client authentication with a caller-supplied signing key.
    /// The certificate file is still read. The private key file is not.
    pub fn load_with_signing_key(
        settings: &ClientSettings,
        key: Arc<dyn rustls::sign::SigningKey>,
    ) -> io::Result<Self> {
        let server_name = ServerName::try_from(settings.server_name.clone())
            .map_err(|_| invalid("invalid inner TLS server name"))?;
        let certified = rustls::sign::CertifiedKey::new(certificates(&settings.cert)?, key);
        certified
            .keys_match()
            .map_err(|_| invalid("invalid inner TLS client identity"))?;
        let roots_pem = credential(&settings.server_ca, false)?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("inner TLS 1.3 unavailable"))?
            .with_root_certificates(trust_roots_from_pem(&roots_pem)?)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        config.key_log = Arc::new(rustls::NoKeyLog);
        Ok(Self {
            kx_floor: kx_floor_gate::Gate::configured(&roots_pem, settings.kx_floor.as_ref())?,
            config: Arc::new(config),
            server_name,
        })
    }

    #[cfg(feature = "device-enrollment")]
    pub fn with_kx_floor_paths(mut self, paths: kx_floor_paths::FloorPaths) -> Self {
        self.kx_floor = self.kx_floor.with_paths(paths);
        self
    }

    /// Enable a signed floor using the CA snapshot already pinned by this client.
    /// Reads happen for every new connection; clones share revision memory.
    #[cfg(feature = "device-enrollment")]
    pub fn with_kx_floor_path(mut self, path: PathBuf) -> Self {
        self.kx_floor = self.kx_floor.with_path(path);
        self
    }

    pub fn load(settings: &ClientSettings) -> io::Result<Self> {
        let server_name = ServerName::try_from(settings.server_name.clone())
            .map_err(|_| invalid("invalid inner TLS server name"))?;
        let roots_pem = credential(&settings.server_ca, false)?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("inner TLS 1.3 unavailable"))?
            .with_root_certificates(trust_roots_from_pem(&roots_pem)?)
            .with_client_auth_cert(certificates(&settings.cert)?, key(&settings.key)?)
            .map_err(|_| invalid("invalid inner TLS client identity"))?;
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        config.key_log = Arc::new(rustls::NoKeyLog);
        Ok(Self {
            kx_floor: kx_floor_gate::Gate::configured(&roots_pem, settings.kx_floor.as_ref())?,
            config: Arc::new(config),
            server_name,
        })
    }

    /// Build the existing inner TLS client from one caller-held file snapshot.
    /// File custody and issuance binding remain the caller's responsibility.
    pub fn from_captured_pem(
        settings: &ClientSettings,
        roots_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> io::Result<Self> {
        if [roots_pem, cert_pem, key_pem]
            .iter()
            .any(|bytes| bytes.len() as u64 > MAX_CREDENTIAL_BYTES)
        {
            return Err(invalid("inner TLS captured credential exceeds size limit"));
        }
        let server_name = ServerName::try_from(settings.server_name.clone())
            .map_err(|_| invalid("invalid inner TLS server name"))?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("inner TLS 1.3 unavailable"))?
            .with_root_certificates(trust_roots_from_pem(roots_pem)?)
            .with_client_auth_cert(certificates_from_pem(cert_pem)?, key_from_pem(key_pem)?)
            .map_err(|_| invalid("invalid inner TLS client identity"))?;
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        config.key_log = Arc::new(rustls::NoKeyLog);
        Ok(Self {
            kx_floor: kx_floor_gate::Gate::configured(roots_pem, settings.kx_floor.as_ref())?,
            config: Arc::new(config),
            server_name,
        })
    }

    /// Inner TLS client whose private key never enters this process.
    /// `signing_key` must report the certificate's public key; an unknown
    /// match is refused. This does not load a `PrivateKeyDer`.
    pub fn from_signing_key(
        server_name: &str,
        roots_pem: &[u8],
        cert_pem: &[u8],
        signing_key: Arc<dyn rustls::sign::SigningKey>,
    ) -> io::Result<Self> {
        if [roots_pem, cert_pem]
            .iter()
            .any(|bytes| bytes.len() as u64 > MAX_CREDENTIAL_BYTES)
        {
            return Err(invalid("inner TLS captured credential exceeds size limit"));
        }
        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| invalid("invalid inner TLS server name"))?;
        let certified =
            rustls::sign::CertifiedKey::new(certificates_from_pem(cert_pem)?, signing_key);
        certified
            .keys_match()
            .map_err(|_| invalid("invalid inner TLS client identity"))?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("inner TLS 1.3 unavailable"))?
            .with_root_certificates(trust_roots_from_pem(roots_pem)?)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        config.key_log = Arc::new(rustls::NoKeyLog);
        Ok(Self {
            kx_floor: kx_floor_gate::Gate::pinned(roots_pem),
            config: Arc::new(config),
            server_name,
        })
    }

    /// Caller owns a bounded establishment deadline including carrier setup.
    pub async fn connect<S>(&self, carrier: S) -> io::Result<tokio_rustls::client::TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let stream = TlsConnector::from(self.config.clone())
            .connect(self.server_name.clone(), carrier)
            .await
            .map_err(crate::unproven_alert::handshake_failed)?;
        self.kx_floor.check(stream.get_ref().1)?;
        Ok(stream)
    }
}
