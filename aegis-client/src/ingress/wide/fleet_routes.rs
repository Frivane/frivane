//! Fleet route admission while the installed device guard stays armed.
//! Rotation never tears down capture, flushes nftables or exempts destinations.
//! Native sockets remain confined to the already verified service cgroup.
use super::{ipv6_default_gw_dev, pin_wan_exclude, ExcludeLedger, IpWanRoutes, TunEngineConfig};
use aegis_core::{own_fleet::Server, RelaySettings};
use anyhow::{ensure, Context, Result};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    process::{Command, Stdio},
    sync::{Arc, Mutex, OnceLock},
};

#[path = "fleet_routes/guard.rs"]
mod guard;
#[path = "fleet_routes/kernel.rs"]
mod kernel;

struct Routes {
    ledger: Arc<ExcludeLedger>,
    granted: bool,
    initial: BTreeSet<Ipv6Addr>,
    admitted: BTreeSet<Ipv6Addr>,
    ifname: String,
}

static ROUTES: OnceLock<Mutex<Option<Routes>>> = OnceLock::new();

fn routes() -> &'static Mutex<Option<Routes>> {
    ROUTES.get_or_init(|| Mutex::new(None))
}

fn now() -> Result<u64> {
    Ok(aegis_core::secure_channel::registry::unix_now()?)
}

/// The verified connection plan includes ingress endpoints, never their hidden
/// exits or residential agents. Do this before installing the capture halves.
pub(crate) fn configure(cfg: &mut TunEngineConfig) -> Result<()> {
    let Some(_) = aegis_client::own_fleet::load(&cfg.relay_settings, now()?)? else {
        return Ok(());
    };
    guard::verify()?;
    // A fleet candidate is pinned at admission, so one unavailable family or
    // failed pin cannot prevent capture and the other candidates from starting.
    let initial: BTreeSet<_> = if cfg.capture_grant_socket.is_some() {
        grant_excludes(&cfg.relay_settings)?
            .unwrap_or_default()
            .into_iter()
            .collect()
    } else {
        BTreeSet::new()
    };
    cfg.relay_excludes = initial.iter().copied().map(IpAddr::V6).collect();
    let mut slot = routes()
        .lock()
        .map_err(|_| anyhow::anyhow!("fleet route lock refused"))?;
    ensure!(slot.is_none(), "fleet capture already configured");
    *slot = Some(Routes {
        ledger: cfg
            .exclude_ledger
            .clone()
            .context("fleet route ledger missing")?,
        granted: cfg.capture_grant_socket.is_some(),
        initial,
        admitted: BTreeSet::new(),
        ifname: cfg.ifname.clone(),
    });
    tracing::info!(
        "Флот подключён к захвату всего устройства. Защита сети сохраняется при смене сервера."
    );
    Ok(())
}

/// The immutable F20 grant covers the common cycle's first usable ingress.
/// Owner rendering and worker startup use the same signed plan and preference.
/// F20: результат зависит от сети, ревизии и предпочтения в момент вызова.
/// Владелец вычисляет grant при установке, worker — при старте. Их несовпадение
/// может отказать в запуске захвата; согласование с фактическим grant.pinned
/// остаётся отдельной задачей. Штатный установщик запрещает F20 с device TLS.
pub(crate) fn grant_excludes(settings: &RelaySettings) -> Result<Option<Vec<Ipv6Addr>>> {
    let Some(state) = aegis_client::own_fleet::load(settings, now()?)? else {
        return Ok(None);
    };
    let fleet = state.verify(now()?)?;
    let mut cycle = fleet.connection_attempts(now()?, state.preferred.as_deref())?;
    let ipv6_available = ipv6_default_gw_dev().is_some();
    while let Some(server) = cycle.current(now()?)? {
        match server.relay.ip() {
            IpAddr::V4(address) if ipv4_route_available(address) => return Ok(Some(vec![])),
            IpAddr::V6(address) if ipv6_available => return Ok(Some(vec![address])),
            _ => {
                cycle.failed(
                    aegis_core::own_fleet::Failure::TransportBeforeAuthentication,
                    now()?,
                )?;
            }
        }
    }
    Ok(Some(vec![]))
}

fn ipv4_route_available(address: std::net::Ipv4Addr) -> bool {
    Command::new("ip")
        .args(["-4", "route", "get", &address.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Called only with the common opener's resolved signed candidate. Route I/O
/// is serialized, including concurrent DNS, TCP, UDP and control operations.
/// No worker-provided path, address list or nft batch is accepted here.
pub(crate) async fn before_attempt(server: &Server) -> Result<()> {
    let address = server.relay.ip();
    tokio::task::spawn_blocking(move || admit(address))
        .await
        .context("fleet route admission unavailable")?
}

fn admit(address: IpAddr) -> Result<()> {
    let mut slot = routes()
        .lock()
        .map_err(|_| anyhow::anyhow!("fleet route lock refused"))?;
    let Some(active) = slot.as_mut() else {
        return Ok(());
    };
    guard::verify()?;
    if let IpAddr::V6(address) = address {
        active.pin(address)?;
        active.admitted.insert(address);
    }
    Ok(())
}

impl Routes {
    fn pin(&self, address: Ipv6Addr) -> Result<()> {
        if self.granted {
            // The retained owner's grant is immutable. A newly imported IPv6
            // ingress needs a new grant; the worker never assumes root rights.
            ensure!(
                self.initial.contains(&address),
                "fleet capture grant lacks IPv6 ingress"
            );
        } else {
            let default = kernel::wan_default(&self.ifname)?;
            if !kernel::pin_present(address, &self.ifname, default.as_deref())? {
                // Журнал нужен для уборки, а не для подтверждения маршрута.
                // Ядро может удалить пин или сохранить его через прежний шлюз.
                let (gateway, device) = default
                    .as_ref()
                    .and_then(|hops| hops.first())
                    .context("fleet IPv6 default missing")?;
                kernel::remove_pin(address)?;
                let route = format!("{address}/128 via {gateway} dev {device}");
                ensure!(
                    pin_wan_exclude(Some(&self.ledger), &route, &mut IpWanRoutes)
                        .map_err(|_| anyhow::anyhow!("fleet IPv6 pin refused"))?,
                    "fleet IPv6 pin refused"
                );
            }
        }
        let output = Command::new("ip")
            .args(["-j", "-6", "route", "get", &address.to_string()])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        ensure!(output.status.success(), "fleet IPv6 route readback refused");
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;
        ensure!(
            rows.len() == 1
                && rows[0]["dev"]
                    .as_str()
                    .is_some_and(|dev| dev != self.ifname && dev != "lo"),
            "fleet IPv6 route captured"
        );
        Ok(())
    }
}

/// Permit numeric IPv6 only after its signed attempt passed route admission.
/// Legacy hostname dials keep the established forced-IPv4 loop protection.
pub(crate) fn allows_ipv6(server: &str) -> bool {
    let Ok(SocketAddr::V6(address)) = server.parse() else {
        return false;
    };
    routes().lock().ok().is_some_and(|slot| {
        slot.as_ref()
            .is_some_and(|active| active.admitted.contains(address.ip()))
    })
}

#[cfg(test)]
#[path = "fleet_routes/tests.rs"]
mod tests;

/// Private ledger per isolated fixture; never touch installed recovery records.
#[cfg(test)]
pub(crate) fn test_owner(directory: &std::path::Path) -> super::Ipv6ExcludeOwner {
    super::Ipv6ExcludeOwner {
        ledger: Arc::new(ExcludeLedger::at(
            directory,
            super::LedgerOwner::current(),
            None,
        )),
    }
}
