//! v39 (B-06 menu-bar app, source only; not yet run installed): the pure
//! state model of the AEGIS menu-bar app.
//!
//! The menu-bar app (`bin/host.rs` started from Finder with no arguments)
//! implements no host verb of its own. Every action runs this same signed
//! executable as a child with one existing CLI verb (`menu_flow::HostVerb`),
//! so every identity, filter, profile and leak-guard check is the CLI's own
//! and nothing here can relax one. This module reads what those verbs (and
//! the read-only `systemextensionsctl list`) print and decides what the menu
//! shows and offers. Nothing here calls Apple or changes any state.

use crate::{
    app_group::APPROVED_TEAM_ID,
    configuration::PROVIDER_ID,
    host_lifecycle::{parse_bundle_version, ProfileLine},
    menu_l10n::{lang, tr, Lang},
    provider_xpc::{utc_text, CertStatusReport, StatusReport},
};

#[path = "menu_model/parsing.rs"]
mod parsing;
pub use parsing::*;

/// What one read-only probe returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Probe<T> {
    /// Not asked yet (or not asked because a precondition failed).
    #[default]
    Unknown,
    Ok(T),
    /// The verb failed: its exit code (none when it was killed at the outer
    /// bound) and its stderr code.
    Failed {
        exit: Option<i32>,
        code: Option<String>,
    },
}

impl<T> Probe<T> {
    pub fn ok(&self) -> Option<&T> {
        match self {
            Probe::Ok(value) => Some(value),
            _ => None,
        }
    }

    /// The probe failed because the provider's XPC service did not answer
    /// (exit 69) or was not reached in time (75).
    pub fn provider_unreachable(&self) -> bool {
        matches!(
            self,
            Probe::Failed {
                exit: Some(69 | 75),
                ..
            }
        )
    }
}

/// `--filter-status`'s first line: the outcome and, when the provider
/// answered, its mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterView {
    /// `ok`, `not_configured`, `disabled`, `field_mismatch`, `not_attached`,
    /// `provider_unavailable`, `failed`, `timeout`, ...
    pub outcome: String,
    /// `open` or `guarding`, only when the provider answered.
    pub mode: Option<String>,
}

pub fn parse_filter_status(stdout: &str) -> Option<FilterView> {
    let line = result_line(stdout, "filter_result=")?;
    Some(FilterView {
        outcome: field(line, "filter_result")?.to_owned(),
        mode: field(line, "mode").map(str::to_owned),
    })
}

/// The leak guard (the S20b packet filter) as the menu shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardState {
    Unknown,
    /// Configured, exact, enabled and attached; `guarding` while a tunnel
    /// session holds it armed.
    On {
        guarding: bool,
    },
    /// Not configured, disabled or not the reviewed configuration: the menu
    /// app turns it on (`--enable-filter`) before it connects.
    Off,
    /// Enabled, but the provider does not report it attached or does not
    /// answer.
    NotRunning,
    /// The readback itself failed.
    Failed,
}

impl FilterView {
    pub fn guard(&self) -> GuardState {
        match self.outcome.as_str() {
            "ok" => GuardState::On {
                guarding: self.mode.as_deref() == Some("guarding"),
            },
            "not_configured" | "disabled" | "field_mismatch" => GuardState::Off,
            "not_attached" | "provider_unavailable" => GuardState::NotRunning,
            _ => GuardState::Failed,
        }
    }
}

#[path = "menu_model/certificate.rs"]
mod certificate;
pub use certificate::*;

/// v45: the step a join (`--enroll`) reports on stderr
/// (`host_enroll::PROGRESS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinStep {
    Checking,
    Preparing,
    Contacting,
    Approving,
    Importing,
}

impl JoinStep {
    /// The step of one `enroll_progress=STEP` stderr line.
    pub fn from_progress(line: &str) -> Option<Self> {
        match line.strip_prefix(crate::host_enroll::PROGRESS)? {
            "checking" => Some(Self::Checking),
            "preparing" => Some(Self::Preparing),
            "contacting" => Some(Self::Contacting),
            "approving" => Some(Self::Approving),
            "importing" | "finishing" => Some(Self::Importing),
            _ => None,
        }
    }
}

/// A menu action in progress (one child verb sequence at a time).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    Checking,
    Activating,
    EnablingGuard,
    Importing,
    /// v45: joining with an invitation file, at this step.
    Joining(JoinStep),
    SavingProfile,
    Connecting,
    Disconnecting,
    Stopping,
}

impl Activity {
    pub fn label(self) -> &'static str {
        match self {
            Activity::Checking => tr("Checking…", "Проверка…"),
            Activity::Activating => tr(
                "Turning on the network extension…",
                "Включение сетевого расширения…",
            ),
            Activity::EnablingGuard => {
                tr("Turning on the leak guard…", "Включение защиты от утечек…")
            }
            Activity::Importing => tr("Importing your invitation…", "Импорт приглашения…"),
            Activity::Joining(JoinStep::Checking) => tr(
                "Joining: checking the invitation…",
                "Присоединение: проверка приглашения…",
            ),
            Activity::Joining(JoinStep::Preparing) => tr(
                "Joining: creating this Mac's key…",
                "Присоединение: создание ключа этого Mac…",
            ),
            Activity::Joining(JoinStep::Contacting) => tr(
                "Joining: contacting the Frivane server…",
                "Присоединение: связь с сервером Frivane…",
            ),
            Activity::Joining(JoinStep::Approving) => tr(
                "Joining: waiting for the administrator password…",
                "Присоединение: ожидание пароля администратора…",
            ),
            Activity::Joining(JoinStep::Importing) => tr(
                "Joining: installing your identity…",
                "Присоединение: установка удостоверения…",
            ),
            Activity::SavingProfile => tr(
                "Adding the VPN configuration…",
                "Добавление конфигурации VPN…",
            ),
            Activity::Connecting => tr("Connecting…", "Подключение…"),
            Activity::Disconnecting => tr("Disconnecting…", "Отключение…"),
            Activity::Stopping => tr("Stopping the tunnel…", "Остановка туннеля…"),
        }
    }
}

/// Everything the menu knows, refreshed by `menu_flow::refresh`.
#[derive(Clone, Debug, Default)]
pub struct Observation {
    /// At least one refresh finished.
    pub refreshed: bool,
    /// The app runs from /Applications (`in_applications`).
    pub in_applications: bool,
    /// The running app's CFBundleVersion.
    pub app_build: Option<String>,
    pub extension: ExtensionState,
    pub profiles: Probe<Vec<ProfileLine>>,
    /// Bare `--status`: the provider's session phase and last refusal.
    pub provider: Probe<StatusReport>,
    /// `--ping`: whether the provider holds an imported identity.
    pub identity_present: Option<bool>,
    /// The last answered `--cert-status`.
    pub cert: Option<CertStatusReport>,
    /// One disconnected renewal request per menu application launch.
    pub idle_renew_requested: bool,
    /// One rewrite of a stale profile per menu application launch.
    pub profile_rewrite_requested: bool,
    pub filter: Probe<FilterView>,
    /// The native status and when it was first seen.
    pub status_since: Option<(isize, u64)>,
    pub activity: Option<Activity>,
    /// An activation reported that it waits for the System Settings switch
    /// and no activation has completed since.
    pub approval_requested: bool,
    /// The last action's outcome, for the menu.
    pub notice: Option<String>,
    /// B-06 macOS LAN gateway (G5): the last `--gateway-status` line, when
    /// one was read (the menu app reads it; `refresh` does not).
    pub gateway: Option<crate::gateway_menu::GatewayLine>,
}

impl Observation {
    /// The single AEGIS profile, when exactly one exists.
    pub fn profile(&self) -> Option<&ProfileLine> {
        match self.profiles.ok()?.as_slice() {
            [profile] => Some(profile),
            _ => None,
        }
    }

    pub fn native_status(&self) -> Option<NativeStatus> {
        self.profile()
            .map(|profile| NativeStatus::from_raw(profile.native_vpn_status))
    }

    /// Record the native status now seen (keeps the first-seen time while it
    /// does not change).
    pub fn note_status(&mut self, now: u64) {
        let raw = self.profile().map(|profile| profile.native_vpn_status);
        self.status_since = match (raw, self.status_since) {
            (Some(raw), Some((seen, since))) if seen == raw => Some((seen, since)),
            (Some(raw), _) => Some((raw, now)),
            (None, _) => None,
        };
    }

    fn status_age(&self, now: u64) -> u64 {
        self.status_since
            .map_or(0, |(_, since)| now.saturating_sub(since))
    }

    pub fn guard(&self) -> GuardState {
        self.filter
            .ok()
            .map_or(GuardState::Unknown, FilterView::guard)
    }

    pub fn cert_facet(&self, now: u64) -> CertFacet {
        self.cert
            .as_ref()
            .map_or(CertFacet::Unknown, |report| cert_facet(report, now))
    }

    /// v45: a join needs no confirmation to replace the held identity: there
    /// is none, or it can no longer connect. Unknown presence asks.
    pub fn identity_replaceable(&self, now: u64) -> bool {
        self.identity_present == Some(false)
            || self.cert_facet(now).needs_new_identity()
            || self.refused_expired()
    }

    /// S17b: why the provider holds the tunnel blocked, while there is one
    /// to disconnect.
    fn held(&self) -> Option<BlockReason> {
        if !matches!(
            self.native_status(),
            Some(NativeStatus::Connected | NativeStatus::Reasserting)
        ) {
            return None;
        }
        let refusal = self.provider.ok()?.session_refusal.as_deref()?;
        Some(match crate::epoch_hold::held_code(refusal)? {
            crate::epoch_hold::FILTER_STOPPED => BlockReason::ProtectionOff,
            _ => BlockReason::Refused,
        })
    }

    /// S17b: the provider blocks because the leak guard stopped.
    pub(crate) fn guard_stopped(&self) -> bool {
        self.held() == Some(BlockReason::ProtectionOff)
    }

    /// The provider refused the last session start for an expired identity.
    fn refused_expired(&self) -> bool {
        self.provider.ok().is_some_and(|status| {
            status.session_refusal.as_deref() == Some("session_identity_expired")
        })
    }

    pub(crate) fn extension_build(&self) -> Option<&str> {
        match &self.extension {
            ExtensionState::Enabled { build } => build.as_deref(),
            _ => None,
        }
    }
}

/// A setup step the menu walks the user through, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupStep {
    ActivateExtension,
    UpdateExtension,
    TurnOnLeakGuard,
    ImportIdentity,
    AddVpnConfiguration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// macOS shows Reasserting: the session was lost and is being rebuilt;
    /// every packet is dropped meanwhile.
    Reconnecting,
    /// Connecting for longer than `CONNECTING_GRACE_SECS`.
    StillConnecting,
    /// S17b: the leak-guard filter was switched off under the tunnel. The
    /// provider drops everything until it is on again or the user
    /// disconnects.
    ProtectionOff,
    /// S17b: the provider will not rebuild the session (identity, server pin
    /// or an internal failure) and drops everything until the user
    /// disconnects.
    Refused,
}

/// The one state the menu-bar icon and title show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Primary {
    Checking,
    MoveToApplications,
    NeedsApproval,
    Setup(SetupStep),
    Busy(Activity),
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Blocked(BlockReason),
    CertificateExpired { blocked: bool },
    CertificateRenewing,
    ExtensionNotResponding,
}

/// The actions the menu enables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Actions {
    pub connect: bool,
    pub disconnect: bool,
    /// `--emergency-stop`: stop requests for every AEGIS profile.
    pub force_stop: bool,
    pub setup: Option<SetupStep>,
    pub open_settings: bool,
    pub enable_guard: bool,
    /// The folder import (`--import`); v45: in the More submenu.
    pub import: bool,
    /// v45: "Join with Invitation…" (`--enroll`).
    pub join: bool,
    /// v45: shown at the top of the menu (no identity yet, or it can no
    /// longer connect) instead of in the More submenu.
    pub join_prominent: bool,
    /// B-06 macOS LAN gateway (G5): "Share AEGIS with This Mac's
    /// Network…" and "Stop Sharing with the Network…" (More submenu). Only
    /// offered once a gateway status was read.
    pub gateway_share: bool,
    pub gateway_stop: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuView {
    pub lan: LanMenu,
    pub primary: Primary,
    pub title: String,
    /// SF Symbol name for the menu-bar icon.
    pub symbol: &'static str,
    /// Information lines (not clickable).
    pub details: Vec<String>,
    pub actions: Actions,
}

/// The saved profile is the only source of the checkmark.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanMenu {
    pub checked: bool,
    pub enabled: bool,
    pub reconnect: bool,
}

pub fn lan_menu(obs: &Observation) -> LanMenu {
    let Some(profile) = obs.profile() else {
        return LanMenu::default();
    };
    let status = NativeStatus::from_raw(profile.native_vpn_status);
    LanMenu {
        checked: profile.intent_valid && profile.lan_access.allowed(),
        enabled: obs.activity.is_none()
            && profile.intent_valid
            && profile.owner_generation.is_some()
            && matches!(
                status,
                NativeStatus::Invalid | NativeStatus::Disconnected | NativeStatus::Connected
            ),
        reconnect: status == NativeStatus::Connected,
    }
}

impl Primary {
    pub fn title(self) -> String {
        let text = match self {
            Primary::Checking => tr("Checking…", "Проверка…"),
            Primary::MoveToApplications => tr(
                "Move Frivane to the Applications folder",
                "Переместите Frivane в папку «Программы»",
            ),
            Primary::NeedsApproval => tr(
                "Needs approval in System Settings",
                "Нужно разрешение в Системных настройках",
            ),
            Primary::Setup(SetupStep::ActivateExtension) => tr(
                "Setup needed: turn on the network extension",
                "Нужна настройка: включите сетевое расширение",
            ),
            Primary::Setup(SetupStep::UpdateExtension) => tr(
                "Update ready: finish installing it",
                "Обновление готово: завершите установку",
            ),
            Primary::Setup(SetupStep::TurnOnLeakGuard) => tr(
                "Setup needed: turn on the leak guard",
                "Нужна настройка: включите защиту от утечек",
            ),
            Primary::Setup(SetupStep::ImportIdentity) => tr(
                "Setup needed: join with your invitation",
                "Нужна настройка: присоединитесь по приглашению",
            ),
            Primary::Setup(SetupStep::AddVpnConfiguration) => tr(
                "Setup needed: add the VPN configuration",
                "Нужна настройка: добавьте конфигурацию VPN",
            ),
            Primary::Busy(activity) => activity.label(),
            Primary::Disconnected => tr("Disconnected", "Отключено"),
            Primary::Connecting => tr("Connecting…", "Подключение…"),
            Primary::Connected => tr("Connected", "Подключено"),
            Primary::Disconnecting => tr("Disconnecting…", "Отключение…"),
            Primary::Blocked(BlockReason::Reconnecting) => tr(
                "Blocked by leak guard (reconnecting)",
                "Заблокировано защитой от утечек (переподключение)",
            ),
            Primary::Blocked(BlockReason::StillConnecting) => tr(
                "Blocked by leak guard (connection is taking too long)",
                "Заблокировано защитой от утечек (подключение затянулось)",
            ),
            Primary::Blocked(BlockReason::ProtectionOff) => tr(
                "Protection was switched off: traffic is blocked",
                "Защита была выключена: трафик заблокирован",
            ),
            Primary::Blocked(BlockReason::Refused) => tr(
                "Connection refused: traffic is blocked",
                "Подключение отклонено: трафик заблокирован",
            ),
            Primary::CertificateExpired { blocked: true } => tr(
                "Certificate expired: traffic blocked",
                "Сертификат истёк: трафик заблокирован",
            ),
            Primary::CertificateExpired { blocked: false } => tr(
                "Certificate expired: ask for a new invitation",
                "Сертификат истёк: попросите новое приглашение",
            ),
            Primary::CertificateRenewing => tr("Certificate renewing", "Сертификат обновляется"),
            Primary::ExtensionNotResponding => tr(
                "Network extension not responding",
                "Сетевое расширение не отвечает",
            ),
        };
        text.to_owned()
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Primary::Checking | Primary::Busy(_) => "shield.lefthalf.filled",
            Primary::MoveToApplications | Primary::Setup(_) => "shield.slash",
            Primary::NeedsApproval | Primary::ExtensionNotResponding => "exclamationmark.shield",
            Primary::Disconnected => "shield",
            Primary::Connecting | Primary::Disconnecting => "shield.lefthalf.filled",
            Primary::Connected => "lock.shield.fill",
            Primary::Blocked(_) => "xmark.shield.fill",
            Primary::CertificateExpired { .. } => "exclamationmark.shield.fill",
            Primary::CertificateRenewing => "clock.arrow.circlepath",
        }
    }
}

/// The menu for one observation at `now` (Unix seconds).
pub fn derive(obs: &Observation, now: u64) -> MenuView {
    let primary = primary(obs, now);
    let native = obs.native_status();
    let up = native.is_some_and(NativeStatus::tunnel_up);
    let idle = obs.activity.is_none();
    let enabled = matches!(obs.extension, ExtensionState::Enabled { .. });
    let cert = obs.cert_facet(now);
    let dead = cert.needs_new_identity() || obs.refused_expired();
    let guard = obs.guard();
    let mut actions = Actions {
        connect: idle
            && matches!(
                primary,
                Primary::Disconnected
                    | Primary::CertificateRenewing
                    | Primary::Setup(SetupStep::TurnOnLeakGuard | SetupStep::AddVpnConfiguration)
            ),
        disconnect: idle && up,
        force_stop: idle
            && (matches!(
                primary,
                Primary::Blocked(_) | Primary::CertificateExpired { blocked: true }
            ) || (native == Some(NativeStatus::Disconnecting)
                && obs.status_age(now) > DISCONNECTING_GRACE_SECS)),
        setup: None,
        open_settings: matches!(primary, Primary::NeedsApproval),
        enable_guard: idle
            && enabled
            && (guard == GuardState::Off
                || (obs.guard_stopped() && !matches!(guard, GuardState::On { .. }))),
        import: idle && enabled && !up,
        join: idle && enabled && !up,
        join_prominent: obs.identity_present == Some(false) || dead,
        gateway_share: false,
        gateway_stop: false,
    };
    // B-06 macOS LAN gateway (G5): only once its status was read, so the
    // menu of a Mac that never asked for it is unchanged.
    let gateway = crate::gateway_menu::view(obs.gateway.as_ref());
    actions.gateway_share = idle && enabled && gateway.offer_share;
    actions.gateway_stop = idle && gateway.offer_stop;
    actions.setup = match primary {
        Primary::Setup(step) if idle => Some(step),
        Primary::NeedsApproval if idle => Some(SetupStep::ActivateExtension),
        _ => None,
    };
    let mut details = Vec::new();
    if let Primary::Blocked(reason) = primary {
        details.extend(blocked_advice(reason));
    }
    if obs.refreshed && enabled {
        details.push(guard_text(guard));
        if obs.identity_present != Some(false) && obs.cert.is_some() {
            details.push(cert.text(now));
        }
    }
    if enabled && up && update_pending(obs.app_build.as_deref(), obs.extension_build()) {
        details.push(
            tr(
                "Update ready: disconnect, then choose Finish Update",
                "Обновление готово: отключитесь и выберите «Завершить обновление…»",
            )
            .into(),
        );
    }
    if dead && !matches!(primary, Primary::CertificateExpired { .. }) {
        details.push(
            tr(
                "The certificate can no longer connect: ask for a new invitation, then choose Join with Invitation",
                "С этим сертификатом подключиться нельзя: попросите новое приглашение и выберите «Присоединиться по приглашению…»",
            )
            .into(),
        );
    }
    if let Some(detail) = gateway.detail {
        details.push(detail);
    }
    if let Some(notice) = &obs.notice {
        details.push(notice.clone());
    }
    MenuView {
        lan: lan_menu(obs),
        primary,
        title: primary.title(),
        symbol: primary.symbol(),
        details,
        actions,
    }
}

/// What ends a block that does not end by itself.
fn blocked_advice(reason: BlockReason) -> Option<String> {
    let text = match reason {
        BlockReason::Reconnecting | BlockReason::StillConnecting => return None,
        BlockReason::ProtectionOff => tr(
            "The internet is blocked so that nothing leaves unprotected. Choose Turn On Leak Guard to reconnect, or Disconnect to use the internet without Frivane.",
            "Интернет заблокирован, чтобы ничего не ушло без защиты. Выберите «Включить защиту от утечек…», чтобы переподключиться, или «Отключить», чтобы пользоваться интернетом без Frivane.",
        ),
        BlockReason::Refused => tr(
            "Frivane stopped reconnecting, and the internet stays blocked. Choose Disconnect to use the internet without Frivane, then try Connect again.",
            "Frivane прекратил переподключение, и интернет остаётся заблокированным. Выберите «Отключить», чтобы пользоваться интернетом без Frivane, и попробуйте подключиться снова.",
        ),
    };
    Some(text.to_owned())
}

fn guard_text(guard: GuardState) -> String {
    match guard {
        GuardState::On { guarding: true } => tr(
            "Leak guard: on, guarding traffic",
            "Защита от утечек: включена, трафик под защитой",
        ),
        GuardState::On { guarding: false } => tr("Leak guard: on", "Защита от утечек: включена"),
        GuardState::Off => tr(
            "Leak guard: off (Frivane turns it on before it connects)",
            "Защита от утечек: выключена (Frivane включит её перед подключением)",
        ),
        GuardState::NotRunning => tr(
            "Leak guard: on, but not running",
            "Защита от утечек: включена, но не работает",
        ),
        GuardState::Failed => tr(
            "Leak guard: could not be read",
            "Защита от утечек: состояние не прочитано",
        ),
        GuardState::Unknown => tr(
            "Leak guard: not checked yet",
            "Защита от утечек: ещё не проверена",
        ),
    }
    .to_owned()
}

fn primary(obs: &Observation, now: u64) -> Primary {
    if !obs.refreshed {
        return Primary::Checking;
    }
    if !obs.in_applications {
        return Primary::MoveToApplications;
    }
    let enabled = matches!(obs.extension, ExtensionState::Enabled { .. });
    if obs.extension == ExtensionState::AwaitingApproval || (obs.approval_requested && !enabled) {
        return Primary::NeedsApproval;
    }
    if let Some(activity) = obs.activity {
        return Primary::Busy(activity);
    }
    match obs.extension {
        ExtensionState::Disabled => return Primary::NeedsApproval,
        ExtensionState::NotFound | ExtensionState::Inactive => {
            return Primary::Setup(SetupStep::ActivateExtension)
        }
        ExtensionState::Validating => return Primary::Busy(Activity::Activating),
        ExtensionState::Enabled { .. }
        | ExtensionState::Unknown
        | ExtensionState::AwaitingApproval => {}
    }
    let cert = obs.cert_facet(now);
    let dead = cert.needs_new_identity() || obs.refused_expired();
    // A hold the provider names outranks what is inferred below it.
    if let Some(reason) = obs.held() {
        return Primary::Blocked(reason);
    }
    match obs.native_status() {
        Some(status) if status.tunnel_up() && dead && status != NativeStatus::Disconnecting => {
            return Primary::CertificateExpired { blocked: true }
        }
        Some(NativeStatus::Reasserting) => return Primary::Blocked(BlockReason::Reconnecting),
        Some(NativeStatus::Connecting) if obs.status_age(now) > CONNECTING_GRACE_SECS => {
            return Primary::Blocked(BlockReason::StillConnecting)
        }
        Some(NativeStatus::Connecting) => return Primary::Connecting,
        Some(NativeStatus::Disconnecting) => return Primary::Disconnecting,
        Some(NativeStatus::Connected) => return Primary::Connected,
        _ => {}
    }
    // No tunnel: what setup (if any) is still missing, in setup order.
    if enabled && update_pending(obs.app_build.as_deref(), obs.extension_build()) {
        return Primary::Setup(SetupStep::UpdateExtension);
    }
    if enabled && obs.provider.provider_unreachable() {
        return Primary::ExtensionNotResponding;
    }
    if obs.guard() == GuardState::Off {
        return Primary::Setup(SetupStep::TurnOnLeakGuard);
    }
    if obs.identity_present == Some(false) {
        return Primary::Setup(SetupStep::ImportIdentity);
    }
    if dead {
        return Primary::CertificateExpired { blocked: false };
    }
    if matches!(obs.profiles.ok(), Some(profiles) if profiles.is_empty()) {
        return Primary::Setup(SetupStep::AddVpnConfiguration);
    }
    if cert == CertFacet::Pending {
        return Primary::CertificateRenewing;
    }
    Primary::Disconnected
}

/// The next setup step the wizard should run, or `None` when setup is
/// complete (or cannot continue from here).
pub fn next_setup_step(view: &MenuView) -> Option<SetupStep> {
    view.actions.setup
}

/// Plain-language explanations of host results, for alerts.
#[path = "menu_model/explain.rs"]
pub mod explain;

#[cfg(test)]
#[path = "menu_model_tests.rs"]
mod tests;
