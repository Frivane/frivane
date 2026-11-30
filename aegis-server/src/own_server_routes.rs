//! Server-only H2 route grace. Root plan, service-private fail-closed journal,
//! cached decisions and live stream leases. No TLS/profile authorization grant.
#[cfg(unix)]
use aegis_own_server_policy::route_grace::Admission;
use aegis_own_server_policy::route_grace::RouteGrace;
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf, sync::Arc, time::Duration};
use tokio::{sync::watch, time::Instant};

mod clock;
#[cfg(unix)]
mod store;

const STALE: Duration = Duration::from_secs(3);
pub const PLAN_FILE: &str = "/etc/aegis-own/route-plan.json";
pub const STATE_FILE: &str = "/var/lib/aegis-own-route-state/runtime.json";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub plan_file: PathBuf,
    pub state_file: PathBuf,
    #[serde(default = "default_predecessor")]
    pub predecessor_path: String,
}

fn default_predecessor() -> String {
    aegis_core::secure_channel::GRPC_PATH.into()
}

impl Settings {
    fn locations(&self) -> io::Result<()> {
        if self.plan_file != std::path::Path::new(PLAN_FILE)
            || self.state_file != std::path::Path::new(STATE_FILE)
        {
            return Err(refused());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema: String,
    pub primary: String,
    pub alias: String,
    pub activated_at: u64,
    #[serde(default = "default_days")]
    pub grace_days: u8,
    pub old_credential_not_after: u64,
    pub transition_not_after: u64,
    pub activation_boot_id: String,
    pub activation_boot_secs: u64,
}

fn default_days() -> u8 {
    aegis_own_server_policy::route_grace::DEFAULT_GRACE_DAYS
}

impl Plan {
    pub fn model(&self) -> io::Result<RouteGrace> {
        if self.schema != "aegis.own-server.route-grace.v1"
            || !clock::boot_id(&self.activation_boot_id)
        {
            return Err(refused());
        }
        let credential_cap = self
            .old_credential_not_after
            .checked_sub(86400)
            .ok_or_else(refused)?;
        RouteGrace::activate(
            &self.primary,
            &self.alias,
            self.activated_at,
            Some(self.grace_days),
            credential_cap.min(self.transition_not_after),
        )
        .map_err(|_| refused())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(unix)]
struct Journal {
    schema: String,
    plan_sha256: String,
    last_wall: u64,
    last_boot_secs: u64,
    dirty: bool,
    retired: bool,
}

#[derive(Clone)]
struct View {
    primary: String,
    alias: Option<String>,
    plan: String,
    deadline: Instant,
    checked: Instant,
    valid: bool,
}

pub(crate) struct Runtime {
    view: watch::Sender<View>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteRuntime([redacted])")
    }
}

#[derive(Clone)]
pub(crate) struct Lease {
    view: watch::Receiver<View>,
    plan: String,
    deadline: Instant,
}

impl Lease {
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub(crate) async fn expired(&self) -> io::Error {
        let mut rx = self.view.clone();
        loop {
            let current = rx.borrow_and_update().clone();
            let now = Instant::now();
            if !current.valid
                || current.plan != self.plan
                || current.alias.is_none()
                || now >= self.deadline
                || now >= current.deadline
                || now >= current.checked + STALE
            {
                return refused();
            }
            let cutoff = self
                .deadline
                .min(current.deadline)
                .min(current.checked + STALE);
            tokio::select! {
                _ = tokio::time::sleep_until(cutoff) => {},
                changed = rx.changed() => if changed.is_err() { return refused(); },
            }
        }
    }
}

pub(crate) async fn expired(lease: Option<&Lease>) -> io::Error {
    match lease {
        Some(lease) => lease.expired().await,
        None => std::future::pending().await,
    }
}

impl Runtime {
    #[cfg(all(test, unix))]
    pub(crate) fn for_test(primary: &str, alias: &str, deadline: Instant) -> Arc<Self> {
        let (view, _) = watch::channel(View {
            primary: primary.into(),
            alias: Some(alias.into()),
            plan: "test-only".into(),
            deadline,
            checked: Instant::now(),
            valid: true,
        });
        Arc::new(Self { view })
    }
    #[cfg(unix)]
    pub(crate) fn open(settings: &Settings) -> io::Result<Arc<Self>> {
        settings.locations()?;
        if !cfg!(target_os = "linux") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "route grace requires Linux boot continuity",
            ));
        }
        store::committed_package_state()?;
        let mut store = store::Store::open(settings)?;
        let first = store.tick(Instant::now())?;
        let (view, _) = watch::channel(first);
        let runtime = Arc::new(Self { view });
        let weak = Arc::downgrade(&runtime);
        std::thread::Builder::new()
            .name("own-route-grace".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(runtime) = weak.upgrade() else {
                    return;
                };
                match store.tick(Instant::now()) {
                    Ok(view) => {
                        runtime.view.send_replace(view);
                    }
                    Err(_) => runtime.view.send_modify(|view| {
                        view.valid = false;
                        view.alias = None;
                    }),
                }
            })?;
        Ok(runtime)
    }

    #[cfg(not(unix))]
    pub(crate) fn open(_settings: &Settings) -> io::Result<Arc<Self>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "route grace requires Unix custody",
        ))
    }

    pub(crate) fn admit(&self, path: &str) -> io::Result<Option<Lease>> {
        let view = self.view.borrow();
        let now = Instant::now();
        if !view.valid || now >= view.checked + STALE {
            return Err(refused());
        }
        if path == view.primary {
            return Ok(None);
        }
        if view.alias.as_deref() != Some(path) || now >= view.deadline {
            return Err(refused());
        }
        Ok(Some(Lease {
            view: self.view.subscribe(),
            plan: view.plan.clone(),
            deadline: view.deadline,
        }))
    }
}

pub(crate) fn validate_scope(cfg: &crate::config::ServerConfig) -> anyhow::Result<()> {
    fallback_guard(cfg, epoch_exists)?;
    if cfg.transport.own_server_routes.is_none() {
        return Ok(());
    }
    cfg.transport
        .own_server_routes
        .as_ref()
        .ok_or_else(refused)?
        .locations()?;
    // A static H mount would be silently ignored by the grace dispatcher.
    // Enrollment forwarding runs before it and has no epoch/cutoff lease.
    anyhow::ensure!(
        cfg.transport.secure_grpc_path.is_none() && cfg.transport.own_enrollment.is_none(),
        "route grace cannot combine static secure_grpc_path or own_enrollment; explicit credential-bound migration required"
    );
    anyhow::ensure!(
        own_layout(cfg),
        "route grace requires the fixed own-server credential namespace"
    );
    anyhow::ensure!(cfg.transport.inner_tls.as_ref().is_some_and(|tls|tls.device_registry.is_some()) && cfg.auth_token.is_empty()
        && cfg.legacy_auth_tokens.is_empty() && cfg.fallback=="close"
        && cfg.transport.https_bridge.is_none() && cfg.transport.fronted_origin.is_none()
        && cfg.transport.secure_websocket_path.is_none() && cfg.transport.quic_listen.is_none()
        && cfg.transport.secure_quic_authority.is_none()
        && !cfg.transport.quic_required && !cfg.bundle_endpoint.enabled,
        "route grace currently requires exclusive enrolled H2; alternate carriers require credential-bound migration");
    Ok(())
}

fn epoch_exists() -> io::Result<bool> {
    for path in [STATE_FILE, PLAN_FILE] {
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

#[cfg(unix)]
pub(crate) fn refuse_legacy_installer_update(root: &std::path::Path) -> io::Result<()> {
    legacy_update_guard(root, epoch_exists)
}

#[cfg(unix)]
fn legacy_update_guard(
    root: &std::path::Path,
    exists: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    if root == std::path::Path::new("/var/lib/aegis-own") && exists()? {
        return Err(io::Error::other("route epoch requires a route-aware updater; legacy installer refused before floor reservation"));
    }
    Ok(())
}

fn own_layout(cfg: &crate::config::ServerConfig) -> bool {
    let root = std::path::Path::new("/etc/aegis-own");
    cfg.cert.starts_with(root)
        || cfg
            .transport
            .inner_tls
            .as_ref()
            .is_some_and(|tls| tls.cert.starts_with(root))
}

fn fallback_guard(
    cfg: &crate::config::ServerConfig,
    exists: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    if cfg.transport.own_server_routes.is_none() && own_layout(cfg) && exists()? {
        return Err(io::Error::other(
            "durable route epoch exists; refusing implicit legacy path fallback",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn decide(
    plan: &Plan,
    journal: &mut Journal,
    now: clock::Sample,
    monotonic: Instant,
) -> io::Result<View> {
    let mut model = plan.model()?;
    let elapsed = now.boot_secs.checked_sub(plan.activation_boot_secs);
    let projected = elapsed.and_then(|e| plan.activated_at.checked_add(e));
    journal.retired |= journal.dirty
        || now.boot_id != plan.activation_boot_id
        || now.wall < journal.last_wall
        || now.boot_secs < journal.last_boot_secs
        || projected.is_none_or(|p| now.wall.saturating_add(1) < p);
    let admitted = if journal.retired {
        Admission::Rejected
    } else {
        model.admit(&plan.alias, now.wall, elapsed)
    };
    let remaining = match admitted {
        Admission::Alias { remaining_secs } => remaining_secs,
        _ => {
            journal.retired = true;
            0
        }
    };
    journal.last_wall = journal.last_wall.max(now.wall);
    journal.last_boot_secs = journal.last_boot_secs.max(now.boot_secs);
    journal.dirty = false;
    let deadline = monotonic
        .checked_add(Duration::from_secs(remaining))
        .ok_or_else(refused)?;
    Ok(View {
        primary: plan.primary.clone(),
        alias: (!journal.retired).then(|| plan.alias.clone()),
        plan: journal.plan_sha256.clone(),
        deadline,
        checked: monotonic,
        valid: true,
    })
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "own-server route unavailable or grace expired",
    )
}

#[cfg(all(test, unix))]
mod tests;
