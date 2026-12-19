//! Text projection shared by app shells. The feed never enters the report.
use super::wire::{local, Check, Network, Report, Shown, Status, Transport};

fn transport(t: Option<Transport>, lang: &str) -> &'static str {
    match t {
        Some(Transport::Tls) => "TLS",
        Some(Transport::Direct) => local(lang, "Direct", "Напрямую", "Directo"),
        Some(Transport::Websocket) => "WebSocket",
        Some(Transport::GrpcStream) => "gRPC",
        Some(Transport::GrpcDatagram) => "gRPC Datagram",
        Some(Transport::Quic) => "QUIC",
        None => "—",
    }
}

pub fn details(s: &Status, lang: &str, limit: usize) -> String {
    let tr = |en, ru, es| local(lang, en, ru, es);
    let elapsed = s.uptime_ms.map_or_else(
        || "—".into(),
        |ms| {
            let n = ms / 1000;
            format!("{:02}:{:02}:{:02}", n / 3600, n / 60 % 60, n % 60)
        },
    );
    let network = match s.network_type {
        Some(Network::Wifi) => "Wi-Fi",
        Some(Network::Ethernet) => "Ethernet",
        Some(Network::Mobile) => tr("Mobile", "Мобильная сеть", "Móvil"),
        None => "—",
    };
    let ms = tr("ms", "мс", "ms");
    let metric =
        |n: Option<f64>, unit: &str| n.map_or_else(|| "—".into(), |n| format!("{n:.1} {unit}"));
    let state = if s.running {
        tr("Running", "Работает", "En marcha")
    } else {
        tr("Stopped", "Остановлено", "Detenido")
    };
    let mut lines = vec![
        format!("{state}   {elapsed}"),
        format!("{}   {network}", tr("Network", "Сеть", "Red")),
        format!(
            "{}   {}",
            tr("Transport", "Транспорт", "Transporte"),
            transport(s.transport, lang)
        ),
        format!(
            "{}   {}",
            tr("Latency", "Задержка", "Latencia"),
            metric(s.latency_ms, ms)
        ),
        format!(
            "{}   {}",
            tr("Jitter", "Джиттер", "Variación"),
            metric(s.jitter_ms, ms)
        ),
        format!(
            "{}   {}",
            tr("Packet loss", "Потери пакетов", "Pérdida de paquetes"),
            metric(s.loss_percent, "%")
        ),
        tr(
            "Brain activity",
            "Активность Мозга",
            "Actividad del cerebro",
        )
        .into(),
    ];
    if !s.feed_enabled {
        lines.push(
            tr(
                "Disabled for privacy",
                "Отключено для приватности",
                "Desactivado por privacidad",
            )
            .into(),
        );
    } else if s.events.is_empty() {
        lines.push(tr("No events yet", "Событий пока нет", "Sin eventos").into());
    } else {
        lines.extend(
            s.events
                .iter()
                .rev()
                .take(limit.min(50))
                .map(|e| e.line(lang)),
        );
    }
    lines.join("\n")
}

/// Plain-words result lines. Codes stay in the JSON report only; rows the
/// operating system checks itself are left out. Pure: the installer's IPv6
/// record arrives in `r.server_ipv6`.
pub fn results(r: &Report, lang: &str) -> String {
    r.diagnostics_v1
        .iter()
        .filter_map(|row| {
            let name = match row.check {
                Check::DnsRoute => "DNS",
                Check::Ipv4Route => "IPv4",
                Check::Ipv6Route => "IPv6",
                Check::Relay => transport(row.transport, lang),
                Check::Service => local(lang, "Service", "Служба", "Servicio"),
            };
            match row.shown(r.server_ipv6, lang) {
                Shown::Hidden => None,
                Shown::After(text) => Some(format!("{name}   {text}")),
                Shown::Whole(line) => Some(line.to_owned()),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
