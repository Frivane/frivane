use super::*;

impl Server {
    #[cfg(feature = "device-enrollment")]
    pub fn floor_delivery(&self) -> io::Result<Vec<u8>> {
        self.kx_floor.delivery()
    }

    #[cfg(feature = "device-enrollment")]
    pub fn with_kx_floor_paths(mut self, paths: kx_floor_paths::FloorPaths) -> Self {
        self.kx_floor = self.kx_floor.with_paths(paths);
        self
    }

    /// Enable a floor signed by the same device CA used by the TLS verifier.
    #[cfg(feature = "device-enrollment")]
    pub fn with_kx_floor_path(mut self, path: PathBuf) -> Self {
        self.kx_floor = self.kx_floor.with_path(path);
        self
    }

    pub fn load(settings: &ServerSettings) -> io::Result<Self> {
        Self::load_with_registry_reader(settings, registry::RuntimeRegistry::load, false)
    }

    /// Relay startup may overlap an operator's durable registry publication.
    /// This bounded blocking API retries only that verified registry read;
    /// callers on async executors must invoke it through spawn_blocking.
    pub fn load_for_startup(settings: &ServerSettings) -> io::Result<Self> {
        Self::load_with_registry_reader(
            settings,
            registry::RuntimeRegistry::load_for_startup,
            false,
        )
    }

    /// `group`: devices come from the owner-signed group list instead of the
    /// registry or static pins; the caller replaces the client verifier.
    pub(super) fn load_with_registry_reader(
        settings: &ServerSettings,
        read_registry: impl FnOnce(&Path) -> io::Result<registry::RuntimeRegistry>,
        group: bool,
    ) -> io::Result<Self> {
        if !(1..=60_000).contains(&settings.handshake_timeout_ms) {
            return Err(invalid("inner TLS handshake timeout must be 1..60000ms"));
        }
        if !(1..=MAX_TCP_IDLE_MS).contains(&settings.idle_timeout_ms) {
            return Err(invalid("inner TLS idle timeout must be 1..86400000ms"));
        }
        let limits = &settings.admission;
        if !(1..=4096).contains(&limits.max_handshakes)
            || !(1..=65_536).contains(&limits.max_sessions)
            || !(1..=limits.max_handshakes).contains(&limits.max_handshakes_per_peer)
            || !(1..=limits.max_sessions).contains(&limits.max_sessions_per_peer)
        {
            return Err(invalid("invalid inner TLS admission limits"));
        }
        let session_quota = limits.session_quota()?;
        if group
            && (settings.device_registry.is_some() || !settings.allowed_client_sha256.is_empty())
        {
            return Err(invalid(
                "inner TLS group mode replaces the device registry and static pins",
            ));
        }
        if (!group
            && settings.allowed_client_sha256.is_empty()
            && settings.device_registry.is_none())
            || settings.allowed_client_sha256.len() > 4096
        {
            return Err(invalid(
                "inner TLS requires 1..4096 allowed device certificates",
            ));
        }
        if settings.device_registry.is_some() && !settings.allowed_client_sha256.is_empty() {
            return Err(invalid(
                "inner TLS device registry and static device pins are mutually exclusive",
            ));
        }
        let registry = settings
            .device_registry
            .as_deref()
            .map(read_registry)
            .transpose()?;
        let mut allowed_clients = HashSet::new();
        for fingerprint in &settings.allowed_client_sha256 {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(fingerprint, &mut bytes)
                .map_err(|_| invalid("invalid allowed device certificate SHA-256"))?;
            if !allowed_clients.insert(bytes) {
                return Err(invalid("duplicate allowed device certificate"));
            }
        }
        let ca_pem = credential(&settings.client_ca, false)?;
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(trust_roots_from_pem(&ca_pem)?),
            provider(),
        )
        .build()
        .map_err(|_| invalid("invalid inner TLS client verifier"))?;
        let allowed_clients = Arc::new(allowed_clients);
        let verifier = Arc::new(early_device_verifier::CurrentDeviceVerifier::new(
            verifier,
            allowed_clients.clone(),
            registry.clone(),
        ));
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("inner TLS 1.3 unavailable"))?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(server_identity::resolver(
                certificates(&settings.cert)?,
                key(&settings.key)?,
                &provider(),
                &settings.cert,
            )?);
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.max_early_data_size = 0;
        config.key_log = Arc::new(rustls::NoKeyLog);
        Ok(Self {
            kx_floor: kx_floor_gate::Gate::configured(&ca_pem, settings.kx_floor.as_ref())?,
            fleet_document: settings.client_ca.with_file_name("own-fleet.json"),
            config: Arc::new(config),
            allowed_clients,
            timeout: Duration::from_millis(settings.handshake_timeout_ms),
            idle_timeout: Duration::from_millis(settings.idle_timeout_ms),
            handshakes: AdmissionPool::new(limits.max_handshakes, limits.max_handshakes_per_peer),
            sessions: SessionPool::new(session_quota),
            registry,
            #[cfg(feature = "device-enrollment")]
            group: None,
        })
    }

    pub fn fleet_document(&self) -> &Path {
        &self.fleet_document
    }

    pub fn handshake_timeout(&self) -> Duration {
        self.timeout
    }
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Preserve all previously valid UDP overrides. Longer budgets are
    /// TCP-only so a silent association cannot hold a slot for hours.
    pub fn udp_idle_timeout(&self) -> Duration {
        if self.idle_timeout > Duration::from_secs(3600) {
            Duration::from_secs(300)
        } else {
            self.idle_timeout
        }
    }

    pub fn try_acquire(&self) -> io::Result<tokio::sync::OwnedSemaphorePermit> {
        self.handshakes
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| capacity())
    }

    pub fn try_acquire_handshake(&self, peer: Option<IpAddr>) -> io::Result<AdmissionPermit> {
        self.handshakes
            .acquire(peer.map(peer_network), self.handshakes.per_peer)
    }

    /// As [`Self::try_acquire_handshake`] for an address that stands for many
    /// clients; its bound is [`group_share`] instead of one peer's quota.
    pub fn try_acquire_group_handshake(&self, group: IpAddr) -> io::Result<AdmissionPermit> {
        self.handshakes
            .acquire(Some(group), self.handshakes.per_group)
    }

    /// Admit one established session for the device that `authorization`
    /// authenticated, charged to `peer` and to that device. Refusal is
    /// `WouldBlock` and never displaces another session. Acquire it before
    /// releasing the handshake permit; dropping it releases every count.
    pub fn try_acquire_session(
        &self,
        peer: Option<IpAddr>,
        authorization: &AuthorizationLease,
    ) -> io::Result<SessionPermit> {
        let per_peer = self.sessions.quota.per_peer;
        self.sessions
            .acquire(peer.map(peer_network), per_peer, authorization.device())
    }

    /// As [`Self::try_acquire_session`] for an address that stands for many
    /// clients. Device quotas and the device reserve apply unchanged.
    pub fn try_acquire_group_session(
        &self,
        group: IpAddr,
        authorization: &AuthorizationLease,
    ) -> io::Result<SessionPermit> {
        let quota = self.sessions.quota;
        self.sessions.acquire(
            Some(group),
            group_share(quota.total, quota.per_peer),
            authorization.device(),
        )
    }

    /// Established sessions currently held, across all devices. Observation
    /// only; it grants nothing.
    pub fn established_sessions(&self) -> usize {
        self.sessions.held()
    }

    pub async fn accept<S>(&self, carrier: S) -> io::Result<tokio_rustls::server::TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.registry.is_some() {
            return Err(invalid(
                "dynamic device authorization requires accept_with_lease",
            ));
        }
        self.accept_with_lease(carrier)
            .await
            .map(|(stream, _)| stream)
    }

    pub fn start_registry_watcher(&self) -> Option<RegistryWatcher> {
        self.registry
            .as_ref()
            .and_then(registry::RuntimeRegistry::start_watcher)
    }

    /// A live authorization-state acknowledgement, never a new disk read.
    pub fn registry_status(&self) -> io::Result<registry::RuntimePolicyStatus> {
        self.registry
            .as_ref()
            .ok_or_else(|| invalid("dynamic registry is required"))?
            .status()
    }

    pub fn has_dynamic_registry(&self) -> bool {
        self.registry.is_some()
    }

    /// Check the current issued leaf before exposing a distinct outer
    /// carrier response. This does not grant a target or allocate a session
    /// lease; the inner TLS handshake repeats the live authorization check.
    pub fn check_current_device_certificate(&self, leaf_der: &[u8]) -> io::Result<()> {
        #[cfg(feature = "device-enrollment")]
        if let Some(group) = &self.group {
            return super::server_group::check_outer(group, leaf_der);
        }
        let fingerprint: [u8; 32] = Sha256::digest(leaf_der).into();
        if let Some(registry) = &self.registry {
            return registry.check_current(fingerprint);
        }
        if self.allowed_clients.contains(&fingerprint) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                AuthenticationFailure::DeviceNotAllowed,
            ))
        }
    }

    pub async fn accept_with_lease<S>(
        &self,
        carrier: S,
    ) -> io::Result<(tokio_rustls::server::TlsStream<S>, AuthorizationLease)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        #[cfg(feature = "device-enrollment")]
        if let Some(group) = self.group.clone() {
            return self.accept_group(carrier, &group).await;
        }
        let deadline = tokio::time::Instant::now() + self.timeout;
        let check_deadline = || {
            if tokio::time::Instant::now() >= deadline {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    AuthenticationFailure::Timeout,
                ))
            } else {
                Ok(())
            }
        };
        check_deadline()?;
        let accepted = tokio::time::timeout_at(
            deadline,
            TlsAcceptor::from(self.config.clone())
                .accept(carrier)
                .into_fallible(),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, AuthenticationFailure::Timeout))?;
        // Tokio polls ready I/O before its timer. A buffered proof completing
        // on a late poll must not become an authorized device channel.
        check_deadline()?;
        let mut stream = match accepted {
            Ok(stream) => stream,
            Err((error, carrier)) => {
                let error = classify_certificate_failure(error);
                if matches!(
                    AuthenticationFailure::from_io(&error),
                    Some(
                        AuthenticationFailure::DeviceNotAllowed
                            | AuthenticationFailure::CertificateRejected(_)
                    )
                ) {
                    deliver_refusal(carrier, deadline).await;
                }
                return Err(error);
            }
        };
        self.kx_floor.check_inbound(&mut stream, deadline).await?;
        let leaf = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    AuthenticationFailure::MissingCertificate,
                )
            })?;
        let fingerprint: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        if let Some(registry) = &self.registry {
            registry.catch_up_watcher().await;
            let lease = registry.lease(fingerprint);
            check_deadline()?;
            let lease = lease?;
            return Ok((stream, lease));
        }
        if !self.allowed_clients.contains(&fingerprint) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                AuthenticationFailure::DeviceNotAllowed,
            ));
        }
        check_deadline()?;
        Ok((stream, AuthorizationLease::static_allowlist(fingerprint)))
    }
}

/// How long a refused device may take to read the alert about its
/// certificate. It closes the stream as soon as it has.
const REFUSAL_LINGER: Duration = Duration::from_secs(2);

/// Let the alert rustls wrote about the client's certificate leave before the
/// carrier closes. A carrier that is only dropped is reset on HTTP/2 and
/// WebSocket, and the reset discards the queued alert: the device then saw
/// a lost connection instead of its refusal. Bounded by the handshake
/// deadline and [`REFUSAL_LINGER`].
async fn deliver_refusal<S>(mut carrier: S, deadline: tokio::time::Instant)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let until = deadline.min(tokio::time::Instant::now() + REFUSAL_LINGER);
    let _ = tokio::time::timeout_at(until, async {
        carrier.shutdown().await?;
        let mut rest = [0u8; 512];
        while carrier.read(&mut rest).await? > 0 {}
        io::Result::Ok(())
    })
    .await;
}
