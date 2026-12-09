//! B-06 macOS LAN gateway, step G5: what the menu shows and offers for
//! the gateway (design §5.8), in English and Russian.
//!
//! The menu implements nothing itself: it reads `--gateway-status` and
//! runs `--gateway-enable BRIDGE CIDR` or `--gateway-disable` as children,
//! so every check is the CLI's and the helper's. This module parses the
//! status line, suggests the scope from the sharing bridges present, and
//! words the prerequisite and the trade-offs the user accepts (owner
//! decisions D3 and D4).
use crate::gateway_scope::{sharing_bridge, Ipv4Net};
use crate::menu_l10n::tr;

/// The fields of one `gateway registration:... state:...` line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayLine {
    pub registration: String,
    pub state: Option<String>,
    pub reason: Option<String>,
    pub lan: Option<String>,
    pub clients: Option<String>,
    pub build_status: Option<String>,
}

impl GatewayLine {
    /// The first `gateway registration:` line of `--gateway-status`.
    pub fn parse(stdout: &str) -> Option<Self> {
        let line = stdout
            .lines()
            .find(|line| line.starts_with("gateway registration:"))?;
        let mut parsed = GatewayLine::default();
        for word in line.split_whitespace().skip(1) {
            let (key, value) = word.split_once(':')?;
            let value = (value != "-").then(|| value.to_owned());
            match key {
                "registration" => parsed.registration = value.unwrap_or_default(),
                "state" => parsed.state = value,
                "reason" => parsed.reason = value,
                "lan" => parsed.lan = value,
                "clients" => parsed.clients = value,
                "build" => {
                    parsed.build_status = value.and_then(|v| v.split('/').nth(1).map(str::to_owned))
                }
                _ => {}
            }
        }
        (!parsed.registration.is_empty()).then_some(parsed)
    }

    /// The helper is registered (or waiting for Login Items approval).
    pub fn registered(&self) -> bool {
        matches!(self.registration.as_str(), "enabled" | "requires_approval")
    }

    /// The gateway holds the Mac's forwarding (any state but off).
    pub fn on(&self) -> bool {
        matches!(
            self.state.as_deref(),
            Some("closed" | "admitted" | "locked" | "retiring")
        )
    }
}

/// The gateway's part of the menu.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayView {
    /// One information line; `None` keeps the menu as it was (gateway off
    /// and not registered).
    pub detail: Option<String>,
    /// "Share AEGIS with This Mac's Network…".
    pub offer_share: bool,
    /// "Stop Sharing with the Network…".
    pub offer_stop: bool,
}

/// The view for `line` (`None`: not read).
pub fn view(line: Option<&GatewayLine>) -> GatewayView {
    let Some(line) = line else {
        return GatewayView::default();
    };
    let detail = match (line.registration.as_str(), line.state.as_deref()) {
        ("requires_approval", _) => Some(
            tr(
                "Network sharing: allow Frivane in Login Items",
                "Доступ для сети: разрешите Frivane в «Объектах входа»",
            )
            .to_owned(),
        ),
        (_, Some("admitted")) => Some(format!(
            "{} {}",
            tr("Network sharing: on for", "Доступ для сети: включён для"),
            line.clients.as_deref().unwrap_or("-")
        )),
        (_, Some("closed")) => Some(
            tr(
                "Network sharing: waiting for the tunnel (devices are blocked)",
                "Доступ для сети: ждёт туннель (устройства заблокированы)",
            )
            .to_owned(),
        ),
        (_, Some("locked")) => Some(
            tr(
                "Network sharing: locked; turn it off or on again",
                "Доступ для сети: заблокирован; выключите или включите заново",
            )
            .to_owned(),
        ),
        (_, Some("retiring")) => Some(
            tr(
                "Network sharing: turning off…",
                "Доступ для сети: выключается…",
            )
            .to_owned(),
        ),
        _ => None,
    };
    GatewayView {
        detail,
        // A bundle without the helper (`not_found`) or one waiting for the
        // Login Items switch offers no share.
        offer_share: !line.on()
            && matches!(line.registration.as_str(), "not_registered" | "enabled"),
        offer_stop: line.on() || line.registered(),
    }
}

/// The scope suggested for the first sharing bridge with one IPv4
/// subnet: `(bridge, subnet CIDR)`.
pub fn suggestion(bridges: &[(String, Vec<(std::net::Ipv4Addr, u8)>)]) -> Option<(String, String)> {
    bridges.iter().find_map(|(name, addresses)| {
        let [(address, prefix)] = addresses.as_slice() else {
            return None;
        };
        if !sharing_bridge(name) {
            return None;
        }
        let subnet = Ipv4Net::containing(*address, *prefix)?;
        Some((name.clone(), subnet.to_string()))
    })
}

/// The share dialog's two operands from the text the user confirmed:
/// `BRIDGE CIDR[,CIDR...]`.
pub fn operands(text: &str) -> Option<(String, String)> {
    let mut words = text.split_whitespace();
    let (bridge, cidrs) = (words.next()?, words.next()?);
    (words.next().is_none() && sharing_bridge(bridge))
        .then(|| (bridge.to_owned(), cidrs.to_owned()))
}

/// The share dialog's title.
pub fn share_title() -> &'static str {
    tr(
        "Share Frivane with this Mac's network",
        "Открыть Frivane для сети этого Mac",
    )
}

/// What the user must know before sharing (design §5.8, D3, D4).
pub fn share_text() -> String {
    [
        tr(
            "Devices on this Mac's shared network will reach the Internet only through Frivane.",
            "Устройства в общей сети этого Mac будут выходить в интернет только через Frivane.",
        ),
        tr(
            "First turn on Internet Sharing yourself in System Settings > General > Sharing; Frivane cannot turn it on.",
            "Сначала сами включите «Общий интернет» в Системных настройках > Основные > Общий доступ: Frivane не может включить его.",
        ),
        tr(
            "While sharing is on, this Mac forwards nothing else: other virtual machines' shared networking stops.",
            "Пока доступ открыт, Mac больше ничего не пересылает: общая сеть других виртуальных машин перестаёт работать.",
        ),
        tr(
            "Devices have no Internet while Frivane is disconnected. IPv6 and ping are not carried. Keep this Mac awake.",
            "Пока Frivane отключён, у устройств нет интернета. IPv6 и ping не передаются. Не давайте Mac засыпать.",
        ),
        tr(
            "Limits by device address (MAC) are not enforced on this bridge.",
            "Ограничения по адресу устройства (MAC) на этом мосту не действуют.",
        ),
        tr(
            "Confirm the bridge and the devices' address range, then type an administrator password.",
            "Проверьте мост и диапазон адресов устройств, затем введите пароль администратора.",
        ),
    ]
    .join("\n\n")
}

/// Shown instead of the dialog when no sharing bridge exists.
pub fn no_bridge_text() -> &'static str {
    tr(
        "No shared network was found. Turn on Internet Sharing in System Settings > General > Sharing (or start the virtual machine that shares this Mac's network), then try again.",
        "Общая сеть не найдена. Включите «Общий интернет» в Системных настройках > Основные > Общий доступ (или запустите виртуальную машину с общей сетью этого Mac) и попробуйте снова.",
    )
}

pub fn stop_title() -> &'static str {
    tr("Stop sharing with the network?", "Закрыть доступ для сети?")
}

pub fn stop_text() -> &'static str {
    tr(
        "Devices on the shared network lose the Internet through Frivane, and this Mac's forwarding returns to what it was. An administrator password is needed.",
        "Устройства общей сети потеряют интернет через Frivane, а пересылка на Mac вернётся в прежнее состояние. Нужен пароль администратора.",
    )
}

/// The menu items' titles.
pub fn share_item() -> &'static str {
    tr(
        "Share Frivane with This Mac's Network…",
        "Открыть Frivane для сети этого Mac…",
    )
}
pub fn stop_item() -> &'static str {
    tr("Stop Sharing with the Network…", "Закрыть доступ для сети…")
}

/// The outcome message of a gateway verb, by its exit code
/// (`gateway_host`).
pub fn outcome(exit: Option<i32>, enable: bool) -> &'static str {
    use crate::gateway_host::*;
    match exit {
        Some(0) if enable => tr(
            "Network sharing is on. Devices get the Internet while Frivane is connected.",
            "Доступ для сети открыт. Устройства выходят в интернет, пока Frivane подключён.",
        ),
        Some(0) => tr("Network sharing is off.", "Доступ для сети закрыт."),
        Some(EXIT_GATEWAY_APPROVAL_REQUIRED) => tr(
            "Allow Frivane in System Settings > General > Login Items & Extensions, then try again.",
            "Разрешите Frivane в Системных настройках > Основные > Объекты входа и расширения, затем попробуйте снова.",
        ),
        Some(EXIT_GATEWAY_REFUSED) => tr(
            "Frivane refused this network or Mac. Nothing was changed. Copy the diagnostics and send them to the person who invited you.",
            "Frivane отказался работать с этой сетью или этим Mac. Ничего не изменено. Скопируйте диагностику и отправьте её тому, кто вас пригласил.",
        ),
        Some(EXIT_GATEWAY_HELPER_UNAVAILABLE) => tr(
            "The Frivane network helper is not available; reinstall Frivane or try again.",
            "Сетевой помощник Frivane недоступен; переустановите Frivane или попробуйте снова.",
        ),
        Some(EXIT_GATEWAY_LOCKED) => tr(
            "Network sharing is locked; turn it off, then on again.",
            "Доступ для сети заблокирован; выключите его и включите заново.",
        ),
        Some(67) => tr(
            "No administrator approved it; nothing was changed.",
            "Администратор не подтвердил; ничего не изменено.",
        ),
        Some(2) => tr(
            "That bridge or address range is not accepted; nothing was changed.",
            "Этот мост или диапазон адресов не подходит; ничего не изменено.",
        ),
        _ => tr(
            "Network sharing did not finish; check the status and try again.",
            "Доступ для сети не настроен до конца; проверьте состояние и попробуйте снова.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::menu_l10n::{with, Lang};

    #[test]
    fn gateway_menu_parses_the_status_line() {
        assert_eq!(
            GatewayLine::parse("gateway registration:not_found\n"),
            Some(GatewayLine {
                registration: "not_found".into(),
                ..GatewayLine::default()
            })
        );
        let line = GatewayLine::parse("noise\ngateway registration:enabled state:admitted reason:provider_gate_open lan:bridge100:23:192.168.64.1/24 tunnel:utun6:31:1280 clients:192.168.64.0/24 authority:local_administrator build:25D2128/candidate forwarding:0/0 pf:on tamper:0 mac_scope:not_enforceable\n").unwrap();
        assert_eq!(line.state.as_deref(), Some("admitted"));
        assert_eq!(line.lan.as_deref(), Some("bridge100:23:192.168.64.1/24"));
        assert_eq!(line.clients.as_deref(), Some("192.168.64.0/24"));
        assert_eq!(line.build_status.as_deref(), Some("candidate"));
        assert!(line.on() && line.registered());
        assert_eq!(GatewayLine::parse("registration:enabled"), None);
        assert_eq!(GatewayLine::parse("gateway registration:"), None);
        let off = GatewayLine::parse(
            "gateway registration:enabled state:off reason:not_enabled lan:- tunnel:- clients:-",
        )
        .unwrap();
        assert!(!off.on());
        assert_eq!(off.clients, None);
    }

    #[test]
    fn gateway_menu_offers_follow_the_state() {
        assert_eq!(view(None), GatewayView::default());
        let line = |text: &str| GatewayLine::parse(text).unwrap();
        let missing = view(Some(&line("gateway registration:not_found")));
        assert_eq!(missing, GatewayView::default());
        let unregistered = view(Some(&line("gateway registration:not_registered")));
        assert_eq!(unregistered.detail, None);
        assert!(unregistered.offer_share && !unregistered.offer_stop);
        let approval = view(Some(&line("gateway registration:requires_approval")));
        assert!(approval.detail.unwrap().contains("Login Items"));
        assert!(!approval.offer_share && approval.offer_stop);
        let on = view(Some(&line(
            "gateway registration:enabled state:admitted clients:192.168.64.0/24",
        )));
        assert_eq!(
            on.detail.as_deref(),
            Some("Network sharing: on for 192.168.64.0/24")
        );
        assert!(!on.offer_share && on.offer_stop);
        let closed = view(Some(&line(
            "gateway registration:enabled state:closed clients:192.168.64.0/24",
        )));
        assert!(closed.detail.unwrap().contains("devices are blocked"));
        let off = view(Some(&line("gateway registration:enabled state:off")));
        assert_eq!(off.detail, None);
        assert!(off.offer_share && off.offer_stop);
    }

    #[test]
    fn gateway_menu_suggests_the_sharing_bridge_scope() {
        let ip = |text: &str| text.parse::<std::net::Ipv4Addr>().unwrap();
        let bridges = vec![
            ("bridge0".to_owned(), vec![(ip("169.254.1.1"), 16)]),
            ("bridge100".to_owned(), vec![(ip("192.168.64.1"), 24)]),
        ];
        assert_eq!(
            suggestion(&bridges),
            Some(("bridge100".into(), "192.168.64.0/24".into()))
        );
        assert_eq!(suggestion(&bridges[..1]), None);
        assert_eq!(
            operands(" bridge100  192.168.64.0/24 "),
            Some(("bridge100".into(), "192.168.64.0/24".into()))
        );
        assert_eq!(operands("bridge100"), None);
        assert_eq!(operands("en0 192.168.64.0/24"), None);
        assert_eq!(operands("bridge100 192.168.64.0/24 extra"), None);
    }

    #[test]
    fn gateway_menu_text_names_every_trade_off_in_both_languages() {
        for (lang, needles) in [
            (
                Lang::En,
                [
                    "Internet Sharing",
                    "forwards nothing else",
                    "IPv6",
                    "awake",
                    "MAC",
                ],
            ),
            (
                Lang::Ru,
                [
                    "Общий интернет",
                    "ничего не пересылает",
                    "IPv6",
                    "засыпать",
                    "MAC",
                ],
            ),
        ] {
            with(lang, || {
                let text = share_text();
                for needle in needles {
                    assert!(text.contains(needle), "{lang:?} {needle}");
                }
                assert!(!share_item().is_empty() && !stop_item().is_empty());
                assert!(!stop_text().is_empty() && !no_bridge_text().is_empty());
                for exit in [
                    Some(0),
                    Some(50),
                    Some(51),
                    Some(52),
                    Some(54),
                    Some(67),
                    Some(2),
                    None,
                ] {
                    assert!(!outcome(exit, true).is_empty());
                }
            });
        }
        with(
            Lang::En,
            || assert!(outcome(Some(0), false).contains("off")),
        );
        with(Lang::Ru, || assert!(share_title().contains("Mac")));
    }
}
