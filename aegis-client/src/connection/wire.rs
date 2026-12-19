//! Shared closed vocabulary. No arbitrary strings in either wire type.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Wifi,
    Mobile,
    Ethernet,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Direct,
    Tls,
    Websocket,
    GrpcStream,
    GrpcDatagram,
    Quic,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    ProtocolSwitched,
    NetworkChanged,
    RouteUnavailable,
    AlternativeRouteSelected,
    ConnectionRestored,
    CertificateRenewed,
    RenewalFailed,
    PathBlocked,
}

pub fn local(lang: &str, en: &'static str, ru: &'static str, es: &'static str) -> &'static str {
    match lang
        .split(['_', '-', '.'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "ru" => ru,
        "es" => es,
        _ => en,
    }
}

impl Code {
    pub fn text(self, lang: &str) -> &'static str {
        match self {
            Self::ProtocolSwitched => local(lang, "Protocol", "Протокол", "Protocolo"),
            Self::NetworkChanged => local(
                lang,
                "Network changed",
                "Сеть изменилась",
                "La red ha cambiado",
            ),
            Self::RouteUnavailable => local(
                lang,
                "Route unavailable",
                "Маршрут недоступен",
                "Ruta no disponible",
            ),
            Self::AlternativeRouteSelected => local(
                lang,
                "Alternative route selected",
                "Выбран другой маршрут",
                "Se eligió otra ruta",
            ),
            Self::ConnectionRestored => local(
                lang,
                "Connection restored",
                "Соединение восстановлено",
                "Conexión restablecida",
            ),
            Self::CertificateRenewed => local(
                lang,
                "Certificate renewed",
                "Сертификат обновлён",
                "Certificado renovado",
            ),
            Self::RenewalFailed => local(
                lang,
                "Renewal failed",
                "Не удалось обновить сертификат",
                "Error de renovación",
            ),
            Self::PathBlocked => local(
                lang,
                "Path blocked by policy",
                "Путь заблокирован политикой",
                "Ruta bloqueada por la política",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum EventSchema {
    #[serde(rename = "connection_event_v1")]
    V1,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum StatusSchema {
    #[serde(rename = "connection_status_v1")]
    V1,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema: EventSchema,
    pub sequence: u64,
    pub code: Code,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Transport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Transport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Timeout,
    Blocked,
    Cooldown,
    Refused,
    Reset,
    Slow,
}

impl Reason {
    fn text(self, lang: &str) -> &'static str {
        match self {
            Self::Timeout => local(lang, "not responding", "не отвечает", "no responde"),
            Self::Blocked => local(lang, "blocked", "заблокирован", "bloqueado"),
            Self::Cooldown => local(
                lang,
                "temporarily unavailable",
                "временно недоступен",
                "no disponible temporalmente",
            ),
            Self::Refused => local(
                lang,
                "connection refused",
                "соединение отклонено",
                "conexión rechazada",
            ),
            Self::Reset => local(
                lang,
                "connection interrupted",
                "соединение прервано",
                "conexión interrumpida",
            ),
            Self::Slow => local(
                lang,
                "too slow",
                "работает слишком медленно",
                "demasiado lento",
            ),
        }
    }
}

impl Transport {
    pub fn name(self, lang: &str) -> &'static str {
        match self {
            Self::Tls => "TLS",
            Self::Direct => local(lang, "direct", "напрямую", "directo"),
            Self::Websocket => "WebSocket",
            Self::GrpcStream => "gRPC",
            Self::GrpcDatagram => "gRPC datagram",
            Self::Quic => "QUIC",
        }
    }
}

impl Event {
    pub fn line(&self, lang: &str) -> String {
        let clock = self.local_seconds.filter(|n| *n < 86400).map_or_else(
            || "—".into(),
            |n| format!("{:02}:{:02}:{:02}", n / 3600, n / 60 % 60, n % 60),
        );
        let mut line = format!("{clock} · {}", self.code.text(lang));
        match (self.from, self.to) {
            (Some(a), Some(b)) if a != b => {
                line.push_str(&format!(": {} → {}", a.name(lang), b.name(lang)));
            }
            (_, Some(t)) | (Some(t), None) => line.push_str(&format!(": {}", t.name(lang))),
            _ => {}
        }
        if let Some(reason) = self.reason {
            line.push_str(" — ");
            if self.to.is_some() {
                if let Some(old) = self.from {
                    line.push_str(old.name(lang));
                    line.push(' ');
                }
            }
            line.push_str(reason.text(lang));
        }
        line
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub schema: StatusSchema,
    pub running: bool,
    pub uptime_ms: Option<u64>,
    pub network_type: Option<Network>,
    pub transport: Option<Transport>,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_percent: Option<f64>,
    pub feed_enabled: bool,
    pub events: Vec<Event>,
}

impl Status {
    pub fn valid_feed(&self) -> bool {
        self.events.len() <= 50 && (self.feed_enabled || self.events.is_empty())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    ConfigLoad,
    ConfigAccess,
    ConfigEncoding,
    ConfigParse,
    ConfigValidation,
    NoTransport,
    EndpointParse,
    ProfileAdmission,
    TcpConnect,
    TlsAuthority,
    TlsConfig,
    TlsHandshake,
    EchRejected,
    AlpnMismatch,
    QuicAuthority,
    QuicConfig,
    QuicBind,
    QuicConnect,
    QuicHandshake,
    Timeout,
    ResolverRead,
    ResolverParse,
    ResolverStub,
    RouteLookup,
    OutsideTunnel,
    UnsupportedPlatform,
    ServiceUnavailable,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    DnsRoute,
    Ipv4Route,
    Ipv6Route,
    Relay,
    Service,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultRow {
    pub check: Check,
    pub transport: Option<Transport>,
    pub refusal_site: Option<Refusal>,
}
/// What the installer recorded about IPv6 through the server. Only the
/// closed case that changes the text view travels in a report.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerIpv6 {
    /// `relay_ipv6=blocked-no-server-v6`: IPv6 stays captured and blocked.
    Absent,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub diagnostics_v1: Vec<ResultRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ipv6: Option<ServerIpv6>,
}

impl Refusal {
    /// Plain words for people. The snake_case code stays in the machine report.
    /// No catch-all arm: a new variant does not compile until it has words.
    pub fn text(self, lang: &str) -> &'static str {
        use Refusal::*;
        let tr = |en, ru, es| local(lang, en, ru, es);
        match self {
            ConfigLoad | ConfigAccess | ConfigEncoding | ConfigParse | ConfigValidation => tr(
                "Settings could not be read",
                "Не удалось прочитать настройки",
                "No se pudo leer la configuración",
            ),
            NoTransport => tr(
                "No connection method is set up",
                "Не настроен ни один способ подключения",
                "No hay ningún método de conexión configurado",
            ),
            EndpointParse => tr(
                "Server address in the settings is wrong",
                "В настройках неверный адрес сервера",
                "La dirección del servidor en la configuración es incorrecta",
            ),
            ProfileAdmission => tr(
                "This connection method cannot be used now",
                "Этот способ подключения сейчас недоступен",
                "Este método de conexión no se puede usar ahora",
            ),
            TcpConnect | Timeout | QuicConnect => tr(
                "Server did not answer",
                "Сервер не ответил",
                "El servidor no respondió",
            ),
            QuicBind => tr(
                "This device could not open a connection",
                "Устройство не смогло открыть соединение",
                "Este dispositivo no pudo abrir una conexión",
            ),
            TlsAuthority | TlsConfig | TlsHandshake | EchRejected | AlpnMismatch
            | QuicAuthority | QuicConfig | QuicHandshake => tr(
                "Secure connection to the server failed",
                "Не удалось установить защищённое соединение с сервером",
                "No se pudo establecer la conexión segura con el servidor",
            ),
            ResolverRead | ResolverParse | ResolverStub => tr(
                "DNS settings problem",
                "Проблема с настройками DNS",
                "Problema con la configuración de DNS",
            ),
            RouteLookup => tr("Route not found", "Маршрут не найден", "Ruta no encontrada"),
            OutsideTunnel => tr(
                "Traffic goes outside the tunnel",
                "Трафик идёт мимо туннеля",
                "El tráfico sale fuera del túnel",
            ),
            UnsupportedPlatform => tr(
                "Checked by the system",
                "Проверяет система",
                "Lo comprueba el sistema",
            ),
            ServiceUnavailable => tr("Not responding", "Не отвечает", "No responde"),
        }
    }
}

/// How the text view shows one result row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// The operating system checks this itself; no row in the text view.
    Hidden,
    /// `name   text`.
    After(&'static str),
    /// One whole sentence that already names the check.
    Whole(&'static str),
}

impl ResultRow {
    pub fn shown(&self, server_ipv6: Option<ServerIpv6>, lang: &str) -> Shown {
        match (self.check, self.refusal_site, server_ipv6) {
            (_, Some(Refusal::UnsupportedPlatform), _) => Shown::Hidden,
            // A route outside the tunnel is a real leak whatever the record says.
            (Check::Ipv6Route, refusal, Some(ServerIpv6::Absent))
                if refusal != Some(Refusal::OutsideTunnel) =>
            {
                Shown::Whole(local(
                    lang,
                    "IPv6 closed: the server has no IPv6, no leak",
                    "IPv6 закрыт: у сервера нет IPv6, утечки нет",
                    "IPv6 cerrado: el servidor no tiene IPv6, no hay fugas",
                ))
            }
            (_, None, _) => Shown::After("OK"),
            (_, Some(refusal), _) => Shown::After(refusal.text(lang)),
        }
    }
}
