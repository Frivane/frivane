//! Fleet is outside the existing carrier loops. A cycle never replays a
//! request once an inner device session has authenticated.
use super::*;
#[cfg(unix)]
use aegis_core::own_fleet::Failure;
use std::cell::Cell;

#[derive(Clone, Copy, Default)]
struct Evidence {
    authenticated: bool,
    retryable: bool,
    /// Start of this server's attempt and the time to inner authentication.
    started: Option<std::time::Instant>,
    authenticated_after: Option<std::time::Duration>,
}

/// Which server to start the next cycle with: the fastest measured one, with
/// hysteresis. In memory for this process and owned by one verified fleet
/// binding: another binding (another fleet, signer or device identity) starts
/// a history of its own, even when its server ids are the same. A fresh
/// process starts from the saved preferred server.
#[cfg(unix)]
static PREFERENCE: std::sync::Mutex<
    Option<(String, aegis_core::own_fleet::preference::Preference)>,
> = std::sync::Mutex::new(None);

/// The history of `binding`; a different binding replaces the old history.
#[cfg(unix)]
fn preference_for<'a>(
    slot: &'a mut Option<(String, aegis_core::own_fleet::preference::Preference)>,
    binding: &str,
) -> &'a mut aegis_core::own_fleet::preference::Preference {
    if slot.as_ref().is_none_or(|(owner, _)| owner != binding) {
        *slot = Some((binding.to_owned(), Default::default()));
    }
    &mut slot.as_mut().expect("set above").1
}

/// Everything that makes a fleet binding distinct.
#[cfg(unix)]
pub(super) fn binding_key(binding: &aegis_client::own_fleet::Binding) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}",
        binding.version,
        binding.profile_sha256,
        binding.fleet_id,
        binding.signing_key,
        binding.mldsa65_key.as_deref().unwrap_or("-"),
        binding.device_ca_sha256
    )
}
tokio::task_local! { static EVIDENCE: Cell<Evidence>; }

pub(super) fn authentication_seen() -> bool {
    EVIDENCE
        .try_with(|cell| cell.get().authenticated)
        .unwrap_or(false)
}

pub(super) fn failed(error: &anyhow::Error, committed: bool) {
    let _ = EVIDENCE.try_with(|cell| {
        let mut evidence = cell.get();
        evidence.retryable = !committed && secure::retryable_pre_auth_failure(error);
        cell.set(evidence);
    });
}

pub(super) async fn authenticated(settings: &RelaySettings) -> anyhow::Result<()> {
    let _ = EVIDENCE.try_with(|cell| {
        let mut evidence = cell.get();
        if !evidence.authenticated {
            evidence.authenticated_after = evidence.started.map(|started| started.elapsed());
        }
        evidence.authenticated = true;
        cell.set(evidence);
    });
    #[cfg(unix)]
    {
        let remembered = match now() {
            Ok(clock) => aegis_client::own_fleet::remember_async(settings.clone(), clock).await,
            Err(error) => Err(error),
        };
        if remembered.is_err() {
            tracing::warn!("fleet preference unavailable; accepted session retained");
            // All reads, mutex waits and syncs run on the blocking pool. A failed
            // write must not turn a completed authentication into a session error.
            let settings = settings.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let retry = match now() {
                    Ok(clock) => aegis_client::own_fleet::remember_async(settings, clock).await,
                    Err(error) => Err(error),
                };
                if retry.is_err() {
                    tracing::warn!("fleet preference retry failed; accepted session retained");
                }
            });
        }
    }
    #[cfg(not(unix))]
    let _ = settings;
    Ok(())
}

#[cfg(unix)]
fn now() -> anyhow::Result<u64> {
    Ok(aegis_core::secure_channel::registry::unix_now()?)
}

trait Operation: Send {
    type Output;
    fn run(
        &mut self,
        settings: &RelaySettings,
    ) -> impl std::future::Future<Output = anyhow::Result<Self::Output>> + Send;
}

#[cfg(unix)]
struct SharedOpener<'a, O> {
    settings: &'a RelaySettings,
    operation: &'a mut O,
    binding: String,
}

#[cfg(unix)]
impl<O: Operation> aegis_core::own_fleet::opener::ServerOpener for SharedOpener<'_, O> {
    type Output = O::Output;
    type Error = anyhow::Error;

    async fn open(
        &mut self,
        server: &aegis_core::own_fleet::Server,
        authentication: &aegis_core::own_fleet::opener::AttemptEvidence,
    ) -> Result<Self::Output, aegis_core::own_fleet::opener::AttemptFailure<Self::Error>> {
        use aegis_core::own_fleet::opener::AttemptFailure;
        let selected =
            aegis_client::own_fleet::project(self.settings, server).map_err(|error| {
                AttemptFailure {
                    error,
                    failure: Failure::Configuration,
                }
            })?;
        #[cfg(target_os = "linux")]
        crate::ingress::wide::tun_smoltcp_engine::fleet_routes::before_attempt(server)
            .await
            .map_err(|_| AttemptFailure {
                error: anyhow::anyhow!("Флот: подготовка сети отклонена. Защита сохраняется."),
                failure: Failure::TransportBeforeAuthentication,
            })?;
        let attempt = Evidence {
            started: Some(std::time::Instant::now()),
            ..Evidence::default()
        };
        let (result, evidence) = EVIDENCE
            .scope(Cell::new(attempt), async {
                let result = self.operation.run(&selected).await;
                (result, EVIDENCE.with(Cell::get))
            })
            .await;
        if evidence.authenticated {
            authentication.mark_authenticated();
        }
        if let (Some(after), Ok(clock)) = (evidence.authenticated_after, now()) {
            if let Ok(mut slot) = PREFERENCE.lock() {
                let micros = u64::try_from(after.as_micros()).unwrap_or(u64::MAX);
                preference_for(&mut slot, &self.binding).opened(&server.id, micros, clock);
            }
        }
        result.map_err(|error| {
            if !evidence.authenticated && aegis_client::foreign_server::is_foreign_server(&error) {
                tracing::warn!(
                    server = %server.id,
                    "Флот: на этом адресе отвечает чужой сервер. Адрес пропущен до конца цикла; защита сети остаётся включённой."
                );
                return AttemptFailure {
                    error,
                    failure: Failure::Trust,
                };
            }
            let retry = !evidence.authenticated
                && (evidence.retryable || secure::retryable_pre_auth_failure(&error));
            if retry {
                tracing::info!("Флот: соединение не установлено. Проверяется следующий разрешённый сервер; защита сети остаётся включённой.");
            }
            AttemptFailure {
                error,
                failure: if retry {
                    Failure::TransportBeforeAuthentication
                } else {
                    Failure::AfterAuthentication
                },
            }
        })
    }
}

async fn walk<O: Operation>(
    settings: &RelaySettings,
    operation: &mut O,
) -> anyhow::Result<O::Output> {
    #[cfg(not(unix))]
    return operation.run(settings).await;
    #[cfg(unix)]
    {
        use aegis_core::own_fleet::opener::{open, OpenError};
        let Some(state) = aegis_client::own_fleet::load(settings, now()?)? else {
            return operation.run(settings).await;
        };
        let fleet = state.verify(now()?)?;
        let binding = binding_key(&state.binding);
        let mut opener = SharedOpener {
            settings,
            operation,
            binding: binding.clone(),
        };
        let fastest = {
            let ids: Vec<&str> = fleet.servers().iter().map(|s| s.id.as_str()).collect();
            let clock = now()?;
            PREFERENCE.lock().ok().and_then(|mut slot| {
                let preference = preference_for(&mut slot, &binding);
                preference.retain(&ids);
                preference.choose(&ids, clock)
            })
        };
        let preferred = fastest.as_deref().or(state.preferred.as_deref());
        // A failed wall clock maps to zero, which the common cycle rejects.
        match open(&fleet, preferred, &mut opener, || now().unwrap_or(0)).await {
            Ok(opened) => Ok(opened.value),
            Err(OpenError::Fleet(error)) => Err(error.into()),
            Err(OpenError::Attempt(error)) => {
                tracing::warn!(
                    "Флот: цикл подключения завершён отказом. Прямой выход не разрешён."
                );
                Err(error)
            }
            Err(OpenError::AllForeign(servers)) => {
                tracing::warn!(
                    "Флот: на всех адресах отвечают чужие серверы. Вероятен перехват в сети. Прямой выход не разрешён."
                );
                Err(aegis_client::foreign_server::ForeignServersEverywhere { servers }.into())
            }
            Err(OpenError::Exhausted) => {
                tracing::warn!("Флот: доступные серверы закончились. Прямой выход не разрешён.");
                anyhow::bail!("fleet exhausted")
            }
        }
    }
}

struct Fetch;
impl Operation for Fetch {
    type Output = Vec<u8>;
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<Self::Output> {
        secure::fetch_fleet(settings).await
    }
}

async fn prepare(
    settings: &RelaySettings,
    fetch: &mut impl Operation<Output = Vec<u8>>,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::{
            collections::BTreeMap,
            sync::{Mutex, OnceLock},
            time::{Duration, Instant},
        };
        let Some(identity) = &settings.inner_tls else {
            return Ok(());
        };
        if aegis_client::own_fleet::load(settings, now()?)?.is_none() {
            return Ok(());
        }
        static REFRESH: OnceLock<Mutex<BTreeMap<std::path::PathBuf, Instant>>> = OnceLock::new();
        let due = {
            let mut refresh = REFRESH
                .get_or_init(Mutex::default)
                .lock()
                .map_err(|_| anyhow::anyhow!("fleet refresh clock unavailable"))?;
            let clock = Instant::now();
            refresh.retain(|_, last| clock.duration_since(*last) < Duration::from_secs(60));
            if refresh.contains_key(&identity.key) || refresh.len() >= 32 {
                false
            } else {
                refresh.insert(identity.key.clone(), clock);
                true
            }
        };
        if due {
            // Discovery is optional while the installed list remains current.
            // Do not include remote errors or document contents in warnings.
            match walk(settings, fetch).await {
                Ok(bytes) => {
                    if aegis_client::own_fleet::update_async(settings.clone(), bytes, now()?)
                        .await
                        .is_err()
                    {
                        tracing::warn!("fleet update rejected; current list retained");
                    }
                }
                Err(_) => tracing::warn!("fleet refresh unavailable; current list retained"),
            }
            // The request may have outlived the saved list or raced a local
            // change. Recheck custody, trust and time before starting a session.
            anyhow::ensure!(
                aegis_client::own_fleet::load(settings, now()?)?.is_some(),
                "installed fleet missing after refresh"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (settings, fetch);
    Ok(())
}

struct Tcp<'a> {
    local: &'a mut TcpStream,
    host: String,
    port: u16,
    initial: Option<&'a [u8]>,
    mimicry: Option<RelayMimicryContext>,
    outcome: Option<&'a RelayOutcomeSink>,
}
impl Operation for Tcp<'_> {
    type Output = ();
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<()> {
        super::relay_tcp_tunnel(
            self.local,
            settings,
            self.host.clone(),
            self.port,
            self.initial,
            self.mimicry,
            self.outcome,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn tcp(
    local: &mut TcpStream,
    settings: &RelaySettings,
    host: String,
    port: u16,
    initial: Option<&[u8]>,
    mimicry: Option<RelayMimicryContext>,
    outcome: Option<&RelayOutcomeSink>,
) -> anyhow::Result<()> {
    if super::local_session_pre_open_aborted(local, initial) {
        return super::relay_tcp_tunnel(local, settings, host, port, initial, mimicry, outcome)
            .await;
    }
    prepare(settings, &mut Fetch).await?;
    walk(
        settings,
        &mut Tcp {
            local,
            host,
            port,
            initial,
            mimicry,
            outcome,
        },
    )
    .await
}

struct Datagram<'a> {
    target: crate::socks5::ConnectTarget,
    payload: &'a [u8],
}
impl Operation for Datagram<'_> {
    type Output = Vec<u8>;
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<Vec<u8>> {
        super::run_relay_udp_datagram_once_inner(settings, self.target.clone(), self.payload).await
    }
}
pub(super) async fn datagram(
    settings: &RelaySettings,
    target: crate::socks5::ConnectTarget,
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    prepare(settings, &mut Fetch).await?;
    walk(settings, &mut Datagram { target, payload }).await
}

struct Udp<'a> {
    host: &'a str,
    port: u16,
    outbound: &'a mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    incoming: &'a tokio::sync::mpsc::Sender<crate::socks5::UdpPacket>,
    associate: bool,
}
impl Operation for Udp<'_> {
    type Output = ();
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<()> {
        if self.associate {
            super::run_relay_udp_associate_flow_inner(
                settings,
                crate::socks5::ConnectTarget {
                    host: self.host.to_owned(),
                    port: self.port,
                },
                self.outbound,
                self.incoming,
            )
            .await
        } else {
            super::run_relay_udp_flow_inner(
                settings,
                self.host,
                self.port,
                self.outbound,
                self.incoming,
            )
            .await
        }
    }
}
pub(super) async fn udp(
    settings: &RelaySettings,
    host: &str,
    port: u16,
    outbound: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    incoming: &tokio::sync::mpsc::Sender<crate::socks5::UdpPacket>,
    associate: bool,
) -> anyhow::Result<()> {
    prepare(settings, &mut Fetch).await?;
    walk(
        settings,
        &mut Udp {
            host,
            port,
            outbound,
            incoming,
            associate,
        },
    )
    .await
}

struct Ack<'a>(&'a aegis_client::online_expectation::OnlineExpectation);
impl Operation for Ack<'_> {
    type Output = tokio::time::Instant;
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<Self::Output> {
        secure::policy_ack_server(settings, self.0).await
    }
}
pub(crate) async fn policy_ack(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
) -> anyhow::Result<tokio::time::Instant> {
    prepare(settings, &mut Fetch).await?;
    walk(settings, &mut Ack(expected)).await
}

#[cfg(all(test, unix))]
#[path = "fleet_tests.rs"]
mod tests;

#[cfg(any(target_os = "linux", all(test, unix)))]
struct Refresh<'a>(&'a aegis_client::online_expectation::OnlineExpectation);
#[cfg(any(target_os = "linux", all(test, unix)))]
impl Operation for Refresh<'_> {
    type Output = (secure::PolicyRefreshSession, tokio::time::Instant);
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<Self::Output> {
        secure::open_policy_refresh_server(settings, self.0).await
    }
}
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) async fn open_policy_refresh(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
) -> anyhow::Result<(secure::PolicyRefreshSession, tokio::time::Instant)> {
    prepare(settings, &mut Fetch).await?;
    walk(settings, &mut Refresh(expected)).await
}

// Other platforms retain the existing carrier address policy.
pub(super) fn allows_ipv6(server: &str) -> bool {
    #[cfg(target_os = "linux")]
    return crate::ingress::wide::tun_smoltcp_engine::fleet_routes::allows_ipv6(server);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = server;
        false
    }
}
